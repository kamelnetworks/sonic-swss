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
extern sai_object_id_t gSwitchId;
extern sai_redis_communication_mode_t gRedisCommunicationMode;
extern PortsOrch *gPortsOrch;

namespace
{
constexpr char configTable[] = "TAM_INT_EXPERIMENT";
constexpr char statusTable[] = "TAM_INT_EXPERIMENT_STATUS";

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
        sai_object_id_t tamInt, uint8_t matchProtocol, RoleAction role)
{
    AclRule rule;
    rule.actions[0] = SAI_ACL_ACTION_TYPE_TAM_INT_OBJECT;
    auto &attrs = rule.entryAttrs;
    attrs[0].id = SAI_ACL_ENTRY_ATTR_TABLE_ID;
    attrs[1].id = SAI_ACL_ENTRY_ATTR_PRIORITY;
    attrs[1].value.u32 = 100;
    attrs[2].id = SAI_ACL_ENTRY_ATTR_ADMIN_STATE;
    attrs[2].value.booldata = true;
    attrs[3].id = SAI_ACL_ENTRY_ATTR_FIELD_IP_PROTOCOL;
    attrs[3].value.aclfield.enable = true;
    attrs[3].value.aclfield.data.u8 = matchProtocol;
    attrs[3].value.aclfield.mask.u8 = 0xff;
    attrs[4].id = SAI_ACL_ENTRY_ATTR_ACTION_TAM_INT_OBJECT;
    attrs[4].value.aclaction.enable = true;
    attrs[4].value.aclaction.parameter.oid = tamInt;

    if (role == RoleAction::Insert || role == RoleAction::Delete)
    {
        const bool insert = role == RoleAction::Insert;
        rule.actionCount = 2;
        rule.actions[1] = insert ? SAI_ACL_ACTION_TYPE_INT_INSERT : SAI_ACL_ACTION_TYPE_INT_DELETE;
        attrs[5].id = insert ? SAI_ACL_ENTRY_ATTR_ACTION_INT_INSERT : SAI_ACL_ENTRY_ATTR_ACTION_INT_DELETE;
        attrs[5].value.aclaction.enable = true;
        attrs[5].value.aclaction.parameter.booldata = true;
    }

    return rule;
}

TamIntExperimentOrch::Result TamIntExperimentOrch::create(
        int32_t reportType, uint32_t deviceId, uint8_t protocol,
        uint8_t matchProtocol, bool extension, RoleAction role)
{
    sai_attribute_t ingress{};
    ingress.id = SAI_SWITCH_ATTR_INGRESS_ACL;
    auto status = sai_switch_api->get_switch_attribute(gSwitchId, 1, &ingress);
    if (status != SAI_STATUS_SUCCESS)
        return {"read_ingress_acl", status};
    if (ingress.value.oid != SAI_NULL_OBJECT_ID)
        return {"ingress_acl_busy", SAI_STATUS_OBJECT_IN_USE};

    sai_attribute_t report{};
    report.id = SAI_TAM_REPORT_ATTR_TYPE;
    report.value.s32 = reportType;
    status = sai_tam_api->create_tam_report(&m_report, gSwitchId, 1, &report);
    if (status != SAI_STATUS_SUCCESS)
    {
        m_report = SAI_NULL_OBJECT_ID;
        return {"create_tam_report", status};
    }

    std::array<sai_attribute_t, 7> intAttrs{};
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
    intAttrs[5].value.oid = m_report;
    intAttrs[6].id = SAI_TAM_INT_ATTR_EXTENSIONS_REPORT_ID;
    intAttrs[6].value.oid = m_report;
    status = sai_tam_api->create_tam_int(&m_int, gSwitchId,
                                         static_cast<uint32_t>(intAttrs.size()) - (extension ? 0u : 1u),
                                         intAttrs.data());
    if (status != SAI_STATUS_SUCCESS)
    {
        m_int = SAI_NULL_OBJECT_ID;
        return {"create_tam_int", status};
    }

    int32_t bindPoint = SAI_ACL_BIND_POINT_TYPE_SWITCH;
    auto rule = makeAclRule(m_int, matchProtocol, role);
    std::array<sai_attribute_t, 4> tableAttrs{};
    tableAttrs[0].id = SAI_ACL_TABLE_ATTR_ACL_STAGE;
    tableAttrs[0].value.s32 = SAI_ACL_STAGE_INGRESS;
    tableAttrs[1].id = SAI_ACL_TABLE_ATTR_ACL_BIND_POINT_TYPE_LIST;
    tableAttrs[1].value.s32list = {1, &bindPoint};
    tableAttrs[2].id = SAI_ACL_TABLE_ATTR_FIELD_IP_PROTOCOL;
    tableAttrs[2].value.booldata = true;
    tableAttrs[3].id = SAI_ACL_TABLE_ATTR_ACL_ACTION_TYPE_LIST;
    tableAttrs[3].value.s32list = {rule.actionCount, rule.actions.data()};
    status = sai_acl_api->create_acl_table(&m_table, gSwitchId, tableAttrs.size(), tableAttrs.data());
    if (status != SAI_STATUS_SUCCESS)
    {
        m_table = SAI_NULL_OBJECT_ID;
        return {"create_acl_table", status};
    }

    rule.entryAttrs[0].value.oid = m_table;
    SWSS_LOG_NOTICE("TAM INT experiment %s: entering create_acl_entry", m_owner.c_str());
    status = sai_acl_api->create_acl_entry(&m_entry, gSwitchId, 4 + rule.actionCount, rule.entryAttrs.data());
    SWSS_LOG_NOTICE("TAM INT experiment %s: create_acl_entry returned %s",
                    m_owner.c_str(), sai_serialize_status(status).c_str());
    if (status != SAI_STATUS_SUCCESS)
    {
        m_entry = SAI_NULL_OBJECT_ID;
        return {"create_acl_entry", status};
    }

    ingress.value.oid = m_table;
    status = sai_switch_api->set_switch_attribute(gSwitchId, &ingress);
    m_bound = status == SAI_STATUS_SUCCESS;
    return {"bind_ingress_acl", status};
}

TamIntExperimentOrch::Result TamIntExperimentOrch::remove()
{
    if (m_bound)
    {
        sai_attribute_t ingress{};
        ingress.id = SAI_SWITCH_ATTR_INGRESS_ACL;
        auto status = sai_switch_api->get_switch_attribute(gSwitchId, 1, &ingress);
        if (status != SAI_STATUS_SUCCESS)
            return {"read_ingress_acl", status};
        if (ingress.value.oid == m_table)
        {
            ingress.value.oid = SAI_NULL_OBJECT_ID;
            status = sai_switch_api->set_switch_attribute(gSwitchId, &ingress);
            if (status != SAI_STATUS_SUCCESS)
                return {"unbind_ingress_acl", status};
        }
        m_bound = false;
    }

    auto removeObject = [](sai_object_id_t &oid, sai_status_t (*removeFn)(sai_object_id_t)) -> sai_status_t
    {
        if (oid == SAI_NULL_OBJECT_ID)
            return SAI_STATUS_SUCCESS;
        auto status = removeFn(oid);
        if (status == SAI_STATUS_SUCCESS || status == SAI_STATUS_ITEM_NOT_FOUND)
        {
            oid = SAI_NULL_OBJECT_ID;
            return SAI_STATUS_SUCCESS;
        }
        return status;
    };

    auto status = removeObject(m_entry, sai_acl_api->remove_acl_entry);
    if (status != SAI_STATUS_SUCCESS)
        return {"remove_acl_entry", status};
    status = removeObject(m_table, sai_acl_api->remove_acl_table);
    if (status != SAI_STATUS_SUCCESS)
        return {"remove_acl_table", status};
    status = removeObject(m_int, sai_tam_api->remove_tam_int);
    if (status != SAI_STATUS_SUCCESS)
        return {"remove_tam_int", status};
    status = removeObject(m_report, sai_tam_api->remove_tam_report);
    if (status != SAI_STATUS_SUCCESS)
        return {"remove_tam_report", status};

    m_owner.clear();
    return {"remove_graph", SAI_STATUS_SUCCESS};
}

void TamIntExperimentOrch::publish(const std::string &key, const char *state,
                                   Result result, const char *roleAction, Result cleanup)
{
    const auto status = sai_serialize_status(result.status);
    const auto cleanupStatus = sai_serialize_status(cleanup.status);
    const bool ownsGraph = key == m_owner;
    std::vector<swss::FieldValueTuple> fields = {
        {"state", state},
        {"stage", result.stage},
        {"sai_status", status},
        {"cleanup_stage", cleanup.stage},
        {"cleanup_sai_status", cleanupStatus},
        {"report_oid", sai_serialize_object_id(ownsGraph ? m_report : SAI_NULL_OBJECT_ID)},
        {"int_oid", sai_serialize_object_id(ownsGraph ? m_int : SAI_NULL_OBJECT_ID)},
        {"table_oid", sai_serialize_object_id(ownsGraph ? m_table : SAI_NULL_OBJECT_ID)},
        {"entry_oid", sai_serialize_object_id(ownsGraph ? m_entry : SAI_NULL_OBJECT_ID)},
    };
    if (roleAction)
        fields.emplace_back("role_action", roleAction);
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
            auto result = key == m_owner ? remove() : Result{"remove_graph", SAI_STATUS_SUCCESS};
            publish(key, result.status == SAI_STATUS_SUCCESS ? "deleted" : "cleanup_failed", result);
        }
        else if (op == SET_COMMAND && key != m_owner)
        {
            const auto &fields = kfvFieldsValues(entry);
            const auto roleField = std::find_if(fields.begin(), fields.end(),
                    [](const auto &fv) { return fvField(fv) == "role_action"; });
            const auto roleAction = roleField == fields.end() ? "none" : fvValue(*roleField);
            const auto role = parseRoleAction(roleAction);

            if (!m_owner.empty())
            {
                publish(key, "failed", {"experiment_busy", SAI_STATUS_OBJECT_IN_USE}, roleAction.c_str());
            }
            else if (!sai_tam_api || !sai_acl_api || !sai_switch_api ||
                     gRedisCommunicationMode == SAI_REDIS_COMMUNICATION_MODE_REDIS_ASYNC)
            {
                publish(key, "failed", {"requires_synchronous_sai", SAI_STATUS_NOT_SUPPORTED}, roleAction.c_str());
            }
            else
            {
                int32_t reportType = -1;
                uint32_t deviceId = 0;
                uint32_t protocol = 0;
                uint32_t matchProtocol = 0;
                bool hasMatchProtocol = false;
                bool validMatchProtocol = true;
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
                    else if (fvField(fv) == "match_protocol")
                    {
                        hasMatchProtocol = true;
                        validMatchProtocol = parseNumber(fvValue(fv), std::numeric_limits<uint8_t>::max(), matchProtocol);
                    }
                    else if (fvField(fv) == "extension")
                        extension = fvValue(fv);
                }

                if (key.empty() || !validDeviceId || !validProtocol || reportType < 0 ||
                    !validMatchProtocol || role == RoleAction::Invalid ||
                    (extension != "true" && extension != "false"))
                {
                    publish(key, "failed", {"validate_config", SAI_STATUS_INVALID_PARAMETER}, roleAction.c_str());
                }
                else
                {
                    m_owner = key;
                    auto result = create(reportType, deviceId, static_cast<uint8_t>(protocol),
                                         static_cast<uint8_t>(hasMatchProtocol ? matchProtocol : protocol),
                                         extension == "true", role);
                    if (result.status == SAI_STATUS_SUCCESS)
                        publish(key, "active", result, roleAction.c_str());
                    else
                    {
                        auto cleanup = remove();
                        publish(key, cleanup.status == SAI_STATUS_SUCCESS ? "failed" : "cleanup_failed",
                                result, roleAction.c_str(), cleanup);
                    }
                }
            }
        }

        pending.erase(it);
    }
}
