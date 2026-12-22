#include "tamintexperimentorch.h"

#include <algorithm>
#include <array>
#include <limits>

#include <sairedis.h>
#include <saitamextensions.h>

#include "logger.h"
#include "portsorch.h"
#include "sai_serialize.h"

extern sai_tam_api_t *sai_tam_api;
extern sai_acl_api_t *sai_acl_api;
extern sai_switch_api_t *sai_switch_api;
extern sai_port_api_t *sai_port_api;
extern sai_samplepacket_api_t *sai_samplepacket_api;
extern sai_object_id_t gSwitchId;
extern sai_redis_communication_mode_t gRedisCommunicationMode;
extern PortsOrch *gPortsOrch;

namespace
{
constexpr char configTable[] = "TAM_INT_EXPERIMENT";
constexpr char statusTable[] = "TAM_INT_EXPERIMENT_STATUS";
constexpr int32_t noProtocolMatch = -1;

bool isPhysicalPort(const Port &port)
{
    return port.m_type == Port::PHY && port.m_port_id != SAI_NULL_OBJECT_ID;
}

bool hasIngressAcl(const Port &port)
{
    return port.m_ingress_acl_table_group_id != SAI_NULL_OBJECT_ID ||
           !port.m_ingress_acl_tables_uset.empty();
}

bool parseNumber(const std::string &text, uint32_t max, uint32_t &value)
{
    if (text.empty())
        return false;

    value = 0;
    for (char digit : text)
    {
        if (digit < '0' || digit > '9' || value > (max - (digit - '0')) / 10)
            return false;
        value = value * 10 + (digit - '0');
    }
    return true;
}
}

TamIntExperimentOrch::TamIntExperimentOrch(swss::DBConnector *configDb, swss::DBConnector *stateDb) :
    Orch(configDb, configTable),
    m_statusTable(stateDb, statusTable)
{
}

TamIntExperimentOrch::RoleAction TamIntExperimentOrch::parseRoleAction(const std::string &role)
{
    if (role == "none")
        return RoleAction::None;
    if (role == "insert")
        return RoleAction::Insert;
    if (role == "delete")
        return RoleAction::Delete;
    return RoleAction::Invalid;
}

TamIntExperimentOrch::AclRule TamIntExperimentOrch::makeAclRule(
        sai_object_id_t tamInt, int32_t matchProtocol, RoleAction role, bool tableRoleAction)
{
    AclRule rule;
    rule.actions[0] = SAI_ACL_ACTION_TYPE_TAM_INT_OBJECT;
    auto &attrs = rule.entryAttrs;
    attrs[0].id = SAI_ACL_ENTRY_ATTR_TABLE_ID;
    attrs[1].id = SAI_ACL_ENTRY_ATTR_PRIORITY;
    attrs[1].value.u32 = 100;
    attrs[2].id = SAI_ACL_ENTRY_ATTR_ADMIN_STATE;
    attrs[2].value.booldata = true;
    if (matchProtocol != noProtocolMatch)
    {
        auto &match = attrs[rule.entryAttrCount++];
        match.id = SAI_ACL_ENTRY_ATTR_FIELD_IP_PROTOCOL;
        match.value.aclfield.enable = true;
        match.value.aclfield.data.u8 = static_cast<uint8_t>(matchProtocol);
        match.value.aclfield.mask.u8 = 0xff;
    }

    auto &binding = attrs[rule.entryAttrCount++];
    binding.id = SAI_ACL_ENTRY_ATTR_ACTION_TAM_INT_OBJECT;
    binding.value.aclaction.enable = true;
    binding.value.aclaction.parameter.oid = tamInt;

    if (role == RoleAction::Insert || role == RoleAction::Delete)
    {
        const bool insert = role == RoleAction::Insert;
        if (tableRoleAction)
        {
            rule.actions[rule.actionCount++] =
                insert ? SAI_ACL_ACTION_TYPE_INT_INSERT : SAI_ACL_ACTION_TYPE_INT_DELETE;
        }
        auto &action = attrs[rule.entryAttrCount++];
        action.id = insert ? SAI_ACL_ENTRY_ATTR_ACTION_INT_INSERT : SAI_ACL_ENTRY_ATTR_ACTION_INT_DELETE;
        action.value.aclaction.enable = true;
        action.value.aclaction.parameter.booldata = true;
    }

    return rule;
}

TamIntExperimentOrch::BindOrder TamIntExperimentOrch::parseBindOrder(const std::string &order)
{
    if (order == "before_entry")
        return BindOrder::BeforeEntry;
    if (order == "after_entry")
        return BindOrder::AfterEntry;
    return BindOrder::Invalid;
}

bool TamIntExperimentOrch::parseSampleRate(const std::string &text, uint32_t &rate)
{
    return parseNumber(text, std::numeric_limits<int32_t>::max(), rate);
}

sai_status_t TamIntExperimentOrch::Graph::getSwitchIngressAcl(sai_attribute_t &attr) const
{
    attr.id = SAI_SWITCH_ATTR_INGRESS_ACL;
    return sai_switch_api->get_switch_attribute(gSwitchId, 1, &attr);
}

sai_status_t TamIntExperimentOrch::Graph::setIngressAcl(const sai_attribute_t &attr) const
{
    if (port == SAI_NULL_OBJECT_ID)
        return sai_switch_api->set_switch_attribute(gSwitchId, &attr);
    return sai_port_api->set_port_attribute(port, &attr);
}

TamIntExperimentOrch::Result TamIntExperimentOrch::Graph::apply(
        const std::string &key, int32_t reportType, uint32_t deviceId, uint8_t protocol,
        int32_t matchProtocol, bool extension, RoleAction role, bool tableRoleAction,
        const Port *bindPort, uint32_t sampleRate, BindOrder order,
        const std::string *inPorts, const PortLookup &lookupPort, Result &cleanup)
{
    std::vector<sai_object_id_t> inPortOids;
    if (inPorts)
    {
        if (bindPort)
            return {"conflicting_bind_ports", SAI_STATUS_INVALID_PARAMETER};

        size_t start = 0;
        while (true)
        {
            const auto end = inPorts->find(',', start);
            const auto name = inPorts->substr(start, end - start);
            Port inputPort;
            if (name.empty() || !lookupPort(name, inputPort) || !isPhysicalPort(inputPort) ||
                std::find(inPortOids.begin(), inPortOids.end(), inputPort.m_port_id) != inPortOids.end())
                return {"resolve_in_ports", SAI_STATUS_INVALID_PARAMETER};

            inPortOids.push_back(inputPort.m_port_id);
            if (end == std::string::npos)
                break;
            start = end + 1;
        }
    }

    if (bindPort && hasIngressAcl(*bindPort))
        return {"port_ingress_acl_busy", SAI_STATUS_OBJECT_IN_USE};

    port = bindPort ? bindPort->m_port_id : SAI_NULL_OBJECT_ID;
    auto result = create(key, reportType, deviceId, protocol, matchProtocol, extension,
                         role, tableRoleAction, sampleRate, order, inPortOids);
    if (result.status != SAI_STATUS_SUCCESS)
        cleanup = remove(key, bindPort);
    return result;
}

TamIntExperimentOrch::Result TamIntExperimentOrch::Graph::create(
        const std::string &key, int32_t reportType, uint32_t deviceId, uint8_t protocol,
        int32_t matchProtocol, bool extension, RoleAction role, bool tableRoleAction,
        uint32_t sampleRate, BindOrder order, std::vector<sai_object_id_t> &inPortOids)
{
    sai_attribute_t ingress{};
    if (port == SAI_NULL_OBJECT_ID)
    {
        const auto status = getSwitchIngressAcl(ingress);
        if (status != SAI_STATUS_SUCCESS)
            return {"read_ingress_acl", status};
        if (ingress.value.oid != SAI_NULL_OBJECT_ID)
            return {"ingress_acl_busy", SAI_STATUS_OBJECT_IN_USE};
        originalIngress = ingress.value.oid;
    }
    else
    {
        ingress.id = SAI_PORT_ATTR_INGRESS_ACL;
    }

    sai_attribute_t reportAttr{};
    reportAttr.id = SAI_TAM_REPORT_ATTR_TYPE;
    reportAttr.value.s32 = reportType;
    auto status = sai_tam_api->create_tam_report(&report, gSwitchId, 1, &reportAttr);
    if (status != SAI_STATUS_SUCCESS)
    {
        report = SAI_NULL_OBJECT_ID;
        return {"create_tam_report", status};
    }

    if (sampleRate != 0)
    {
        std::array<sai_attribute_t, 3> sampleAttrs{};
        sampleAttrs[0].id = SAI_SAMPLEPACKET_ATTR_TYPE;
        sampleAttrs[0].value.s32 = SAI_SAMPLEPACKET_TYPE_SLOW_PATH;
        sampleAttrs[1].id = SAI_SAMPLEPACKET_ATTR_MODE;
        sampleAttrs[1].value.s32 = SAI_SAMPLEPACKET_MODE_EXCLUSIVE;
        sampleAttrs[2].id = SAI_SAMPLEPACKET_ATTR_SAMPLE_RATE;
        sampleAttrs[2].value.u32 = sampleRate;
        status = sai_samplepacket_api->create_samplepacket(&sampler, gSwitchId,
                                                            sampleAttrs.size(), sampleAttrs.data());
        if (status != SAI_STATUS_SUCCESS)
        {
            sampler = SAI_NULL_OBJECT_ID;
            return {"create_samplepacket", status};
        }
    }

    std::array<sai_attribute_t, 8> intAttrs{};
    intAttrs[0].id = SAI_TAM_INT_ATTR_TYPE;
    intAttrs[0].value.s32 = SAI_TAM_INT_TYPE_IFA2;
    intAttrs[1].id = SAI_TAM_INT_ATTR_DEVICE_ID;
    intAttrs[1].value.u32 = deviceId;
    intAttrs[2].id = SAI_TAM_INT_ATTR_INT_PRESENCE_TYPE;
    intAttrs[2].value.s32 = SAI_TAM_INT_PRESENCE_TYPE_L3_PROTOCOL;
    intAttrs[3].id = SAI_TAM_INT_ATTR_INT_PRESENCE_L3_PROTOCOL;
    intAttrs[3].value.u8 = protocol;
    intAttrs[4].id = SAI_TAM_INT_ATTR_INLINE;
    intAttrs[4].value.booldata = false;
    intAttrs[5].id = SAI_TAM_INT_ATTR_REPORT_ID;
    intAttrs[5].value.oid = report;
    uint32_t intAttrCount = 6;
    if (extension)
    {
        auto &attr = intAttrs[intAttrCount++];
        attr.id = SAI_TAM_INT_ATTR_EXTENSIONS_REPORT_ID;
        attr.value.oid = report;
    }
    if (sampler != SAI_NULL_OBJECT_ID)
    {
        auto &attr = intAttrs[intAttrCount++];
        attr.id = SAI_TAM_INT_ATTR_INGRESS_SAMPLEPACKET_ENABLE;
        attr.value.oid = sampler;
    }
    status = sai_tam_api->create_tam_int(&tamInt, gSwitchId, intAttrCount, intAttrs.data());
    if (status != SAI_STATUS_SUCCESS)
    {
        tamInt = SAI_NULL_OBJECT_ID;
        return {"create_tam_int", status};
    }

    int32_t bindPoint = port == SAI_NULL_OBJECT_ID ?
        SAI_ACL_BIND_POINT_TYPE_SWITCH : SAI_ACL_BIND_POINT_TYPE_PORT;
    auto rule = makeAclRule(tamInt, matchProtocol, role, tableRoleAction);
    std::array<sai_attribute_t, 5> tableAttrs{};
    tableAttrs[0].id = SAI_ACL_TABLE_ATTR_ACL_STAGE;
    tableAttrs[0].value.s32 = SAI_ACL_STAGE_INGRESS;
    tableAttrs[1].id = SAI_ACL_TABLE_ATTR_ACL_BIND_POINT_TYPE_LIST;
    tableAttrs[1].value.s32list = {1, &bindPoint};
    tableAttrs[2].id = SAI_ACL_TABLE_ATTR_ACL_ACTION_TYPE_LIST;
    tableAttrs[2].value.s32list = {rule.actionCount, rule.actions.data()};
    uint32_t tableAttrCount = 3;
    if (matchProtocol != noProtocolMatch)
    {
        tableAttrs[tableAttrCount].id = SAI_ACL_TABLE_ATTR_FIELD_IP_PROTOCOL;
        tableAttrs[tableAttrCount++].value.booldata = true;
    }
    if (!inPortOids.empty())
    {
        auto &tableField = tableAttrs[tableAttrCount++];
        tableField.id = SAI_ACL_TABLE_ATTR_FIELD_IN_PORTS;
        tableField.value.booldata = true;

        auto &entryField = rule.entryAttrs[rule.entryAttrCount++];
        entryField.id = SAI_ACL_ENTRY_ATTR_FIELD_IN_PORTS;
        entryField.value.aclfield.enable = true;
        entryField.value.aclfield.data.objlist = {static_cast<uint32_t>(inPortOids.size()), inPortOids.data()};
    }
    status = sai_acl_api->create_acl_table(&table, gSwitchId, tableAttrCount, tableAttrs.data());
    if (status != SAI_STATUS_SUCCESS)
    {
        table = SAI_NULL_OBJECT_ID;
        return {"create_acl_table", status};
    }

    const auto bind = [&] {
        ingress.value.oid = table;
        const auto bindStatus = setIngressAcl(ingress);
        bound = bindStatus == SAI_STATUS_SUCCESS;
        return Result{"bind_ingress_acl", bindStatus};
    };

    if (order == BindOrder::BeforeEntry)
    {
        const auto result = bind();
        if (result.status != SAI_STATUS_SUCCESS)
            return result;
    }

    rule.entryAttrs[0].value.oid = table;
    SWSS_LOG_NOTICE("TAM INT experiment %s: entering create_acl_entry", key.c_str());
    status = sai_acl_api->create_acl_entry(&entry, gSwitchId, rule.entryAttrCount, rule.entryAttrs.data());
    SWSS_LOG_NOTICE("TAM INT experiment %s: create_acl_entry returned %s",
                    key.c_str(), sai_serialize_status(status).c_str());
    if (status != SAI_STATUS_SUCCESS)
    {
        entry = SAI_NULL_OBJECT_ID;
        return {"create_acl_entry", status};
    }

    if (order == BindOrder::AfterEntry)
        return bind();
    return {"create_acl_entry", status};
}

TamIntExperimentOrch::Result TamIntExperimentOrch::Graph::remove(const std::string &key, const Port *currentPort)
{
    Result result{"remove_graph", SAI_STATUS_SUCCESS};
    const auto record = [&](const char *stage, sai_status_t status) {
        result.cleanupSteps.push_back({stage, status});
        SWSS_LOG_NOTICE("TAM INT experiment %s: %s returned %s (%d)", key.c_str(), stage,
                        sai_serialize_status(status).c_str(), status);
        if (status != SAI_STATUS_SUCCESS)
        {
            result.stage = stage;
            result.status = status;
        }
        return status == SAI_STATUS_SUCCESS;
    };

    if (bound)
    {
        sai_attribute_t ingress{};
        if (port != SAI_NULL_OBJECT_ID)
        {
            // A successful port bind required an empty PortsOrch binding.
            // Recheck the live PortsOrch state before clearing our binding.
            if (!currentPort || currentPort->m_port_id != port)
            {
                record("resolve_bound_port", SAI_STATUS_ITEM_NOT_FOUND);
                return result;
            }
            if (hasIngressAcl(*currentPort))
            {
                record("port_ingress_acl_busy", SAI_STATUS_OBJECT_IN_USE);
                return result;
            }
            ingress.id = SAI_PORT_ATTR_INGRESS_ACL;
            ingress.value.oid = SAI_NULL_OBJECT_ID;
            if (!record("unbind_ingress_acl", setIngressAcl(ingress)))
                return result;
        }
        else
        {
            if (!record("read_ingress_acl", getSwitchIngressAcl(ingress)))
                return result;
            if (ingress.value.oid == table)
            {
                ingress.value.oid = originalIngress;
                if (!record("unbind_ingress_acl", setIngressAcl(ingress)))
                    return result;
            }
        }
        bound = false;
    }

    const auto removeObject = [&](const char *stage, sai_object_id_t &oid,
                                  sai_status_t (*removeFn)(sai_object_id_t)) {
        if (oid == SAI_NULL_OBJECT_ID)
            return true;
        if (!record(stage, removeFn(oid)))
            return false;
        oid = SAI_NULL_OBJECT_ID;
        return true;
    };

    if (!removeObject("remove_acl_entry", entry, sai_acl_api->remove_acl_entry))
        return result;
    if (!removeObject("remove_acl_table", table, sai_acl_api->remove_acl_table))
        return result;
    if (!removeObject("remove_tam_int", tamInt, sai_tam_api->remove_tam_int))
        return result;
    if (sampler != SAI_NULL_OBJECT_ID &&
        !removeObject("remove_samplepacket", sampler, sai_samplepacket_api->remove_samplepacket))
        return result;
    if (!removeObject("remove_tam_report", report, sai_tam_api->remove_tam_report))
        return result;

    port = SAI_NULL_OBJECT_ID;
    return result;
}

void TamIntExperimentOrch::publish(const std::string &key, const char *state,
                                   Result result, const std::vector<swss::FieldValueTuple> &configStatus,
                                   Result cleanup)
{
    const auto status = sai_serialize_status(result.status);
    const auto cleanupStatus = sai_serialize_status(cleanup.status);
    const auto &cleanupSteps = result.cleanupSteps.empty() ? cleanup.cleanupSteps : result.cleanupSteps;
    std::string cleanupTrace;
    for (const auto &step : cleanupSteps)
    {
        if (!cleanupTrace.empty())
            cleanupTrace += ',';
        cleanupTrace += std::string(step.stage) + '=' + sai_serialize_status(step.status) +
                        '(' + std::to_string(step.status) + ')';
    }
    const bool ownsGraph = key == m_owner;
    std::vector<swss::FieldValueTuple> fields = {
        {"state", state},
        {"stage", result.stage},
        {"sai_status", status},
        {"cleanup_stage", cleanup.stage},
        {"cleanup_sai_status", cleanupStatus},
        {"cleanup_trace", cleanupTrace},
        {"bind_port_oid", sai_serialize_object_id(ownsGraph ? m_graph.port : SAI_NULL_OBJECT_ID)},
        {"samplepacket_oid", sai_serialize_object_id(ownsGraph ? m_graph.sampler : SAI_NULL_OBJECT_ID)},
        {"report_oid", sai_serialize_object_id(ownsGraph ? m_graph.report : SAI_NULL_OBJECT_ID)},
        {"int_oid", sai_serialize_object_id(ownsGraph ? m_graph.tamInt : SAI_NULL_OBJECT_ID)},
        {"table_oid", sai_serialize_object_id(ownsGraph ? m_graph.table : SAI_NULL_OBJECT_ID)},
        {"entry_oid", sai_serialize_object_id(ownsGraph ? m_graph.entry : SAI_NULL_OBJECT_ID)},
    };
    fields.insert(fields.end(), configStatus.begin(), configStatus.end());
    m_statusTable.set(key, fields);
    SWSS_LOG_NOTICE("TAM INT experiment %s: %s (%s: %s, cleanup %s: %s)",
                    key.c_str(), state, result.stage, status.c_str(), cleanup.stage, cleanupStatus.c_str());
}

void TamIntExperimentOrch::doTask(Consumer &consumer)
{
    if (!gPortsOrch->allPortsReady())
        return;

    auto &pending = consumer.m_toSync;
    while (!pending.empty())
    {
        auto it = pending.begin();
        const auto &entry = it->second;
        const auto &key = kfvKey(entry);
        const auto &op = kfvOp(entry);

        if (op == DEL_COMMAND)
        {
            const bool ownsGraph = key == m_owner;
            Port currentPort;
            const bool foundPort = ownsGraph && m_graph.port != SAI_NULL_OBJECT_ID &&
                                   gPortsOrch->getPort(m_graph.port, currentPort);
            auto result = ownsGraph ? m_graph.remove(key, foundPort ? &currentPort : nullptr) :
                                     Result{"remove_graph", SAI_STATUS_SUCCESS};
            if (ownsGraph && result.status == SAI_STATUS_SUCCESS)
                m_owner.clear();
            publish(key, result.status == SAI_STATUS_SUCCESS ? "deleted" : "cleanup_failed", result);
        }
        else if (op == SET_COMMAND && key != m_owner)
        {
            const auto &fields = kfvFieldsValues(entry);
            const auto findField = [&fields](const char *name) {
                return std::find_if(fields.begin(), fields.end(),
                        [name](const auto &fv) { return fvField(fv) == name; });
            };
            const auto roleField = findField("role_action");
            const auto tableRoleField = findField("table_role_action");
            const auto matchField = findField("match_protocol");
            const auto portField = findField("bind_port");
            const auto inPortsField = findField("in_ports");
            const auto inPorts = inPortsField == fields.end() ? std::string{} : fvValue(*inPortsField);
            const auto sampleField = findField("sample_rate");
            const auto orderField = findField("bind_order");
            const auto bindOrder = orderField == fields.end() ? "before_entry" : fvValue(*orderField);
            const auto order = parseBindOrder(bindOrder);
            uint32_t sampleRate = 0;
            const bool validSampleRate = sampleField == fields.end() ||
                parseSampleRate(fvValue(*sampleField), sampleRate);
            const auto roleAction = roleField == fields.end() ? "none" : fvValue(*roleField);
            const auto tableRoleAction = tableRoleField == fields.end() ? "false" : fvValue(*tableRoleField);
            const auto role = parseRoleAction(roleAction);
            const std::vector<swss::FieldValueTuple> configStatus = {
                {"role_action", roleAction},
                {"table_role_action", tableRoleAction},
                {"match_protocol", matchField == fields.end() ? "none" : fvValue(*matchField)},
                {"bind_port", portField == fields.end() ? "none" : fvValue(*portField)},
                {"in_ports", inPorts},
                {"sample_rate", sampleField == fields.end() ? "0" : fvValue(*sampleField)},
                {"bind_order", bindOrder},
            };

            if (!m_owner.empty())
            {
                publish(key, "failed", {"experiment_busy", SAI_STATUS_OBJECT_IN_USE}, configStatus);
            }
            else if (!sai_tam_api || !sai_acl_api ||
                     (portField == fields.end() ? !sai_switch_api : !sai_port_api) ||
                     (sampleRate != 0 && !sai_samplepacket_api) ||
                     gRedisCommunicationMode == SAI_REDIS_COMMUNICATION_MODE_REDIS_ASYNC)
            {
                publish(key, "failed", {"requires_synchronous_sai", SAI_STATUS_NOT_SUPPORTED}, configStatus);
            }
            else
            {
                int32_t reportType = -1;
                uint32_t deviceId = 0;
                uint32_t protocol = 0;
                uint32_t matchProtocol = 0;
                const bool validMatchProtocol = matchField == fields.end() ||
                    parseNumber(fvValue(*matchField), std::numeric_limits<uint8_t>::max(), matchProtocol);
                const bool validTableRoleAction = tableRoleAction == "true" || tableRoleAction == "false";
                bool validDeviceId = false;
                bool validProtocol = false;
                std::string extension;

                for (const auto &fv : kfvFieldsValues(entry))
                {
                    if (fvField(fv) == "report_type")
                    {
                        if (fvValue(fv) == "vendor_extn")
                            reportType = SAI_TAM_REPORT_TYPE_VENDOR_EXTN;
                        else if (fvValue(fv) == "ipfix")
                            reportType = SAI_TAM_REPORT_TYPE_IPFIX;
                        else if (fvValue(fv) == "proto")
                            reportType = SAI_TAM_REPORT_TYPE_PROTO;
                    }
                    else if (fvField(fv) == "device_id")
                        validDeviceId = parseNumber(fvValue(fv), std::numeric_limits<uint32_t>::max(), deviceId);
                    else if (fvField(fv) == "protocol")
                        validProtocol = parseNumber(fvValue(fv), std::numeric_limits<uint8_t>::max(), protocol);
                    else if (fvField(fv) == "extension")
                        extension = fvValue(fv);
                }

                if (key.empty() || !validDeviceId || !validProtocol || reportType < 0 ||
                    !validMatchProtocol || !validTableRoleAction || !validSampleRate ||
                    role == RoleAction::Invalid || order == BindOrder::Invalid ||
                    (extension != "true" && extension != "false"))
                {
                    publish(key, "failed", {"validate_config", SAI_STATUS_INVALID_PARAMETER}, configStatus);
                }
                else
                {
                    Port bindPort;
                    if (portField != fields.end() &&
                        (!gPortsOrch->getPort(fvValue(*portField), bindPort) ||
                         !isPhysicalPort(bindPort)))
                    {
                        publish(key, "failed", {"resolve_bind_port", SAI_STATUS_INVALID_PARAMETER}, configStatus);
                        pending.erase(it);
                        continue;
                    }

                    m_owner = key;
                    Result cleanup{"none", SAI_STATUS_SUCCESS};
                    auto result = m_graph.apply(key, reportType, deviceId, static_cast<uint8_t>(protocol),
                            matchField == fields.end() ? noProtocolMatch : static_cast<int32_t>(matchProtocol),
                            extension == "true", role, tableRoleAction == "true",
                            portField == fields.end() ? nullptr : &bindPort, sampleRate, order,
                            inPortsField == fields.end() ? nullptr : &inPorts,
                            [](const std::string &name, Port &port) { return gPortsOrch->getPort(name, port); },
                            cleanup);
                    if (result.status == SAI_STATUS_SUCCESS)
                        publish(key, "active", result, configStatus);
                    else
                    {
                        if (cleanup.status == SAI_STATUS_SUCCESS)
                            m_owner.clear();
                        publish(key, cleanup.status == SAI_STATUS_SUCCESS ? "failed" : "cleanup_failed",
                                result, configStatus, cleanup);
                    }
                }
            }
        }

        else if (op == SET_COMMAND && key == m_owner)
        {
            SWSS_LOG_NOTICE("TAM INT experiment %s: delete the fixture before changing fields", key.c_str());
        }

        pending.erase(it);
    }
}
