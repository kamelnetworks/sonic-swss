#include <algorithm>

#include <gtest/gtest.h>
#include <saitamextensions.h>

#include "orch.h"
#include "port.h"

#define private public
#include "tamintexperimentorch.h"
#undef private

TEST(TamIntExperimentOrchTest, AclRoleActionsAndOptionalProtocol)
{
    using Fixture = TamIntExperimentOrch;
    struct Case
    {
        const char *name;
        int32_t tableAction;
        sai_attr_id_t entryAction;
    };
    const Case cases[] = {
        {"none", 0, 0},
        {"insert", SAI_ACL_ACTION_TYPE_INT_INSERT, SAI_ACL_ENTRY_ATTR_ACTION_INT_INSERT},
        {"delete", SAI_ACL_ACTION_TYPE_INT_DELETE, SAI_ACL_ENTRY_ATTR_ACTION_INT_DELETE},
    };

    for (const auto &test : cases)
    {
        for (const bool tableRole : {false, true})
        {
            for (const int32_t protocol : {-1, 0, 6, 17})
            {
                SCOPED_TRACE(::testing::Message() << test.name << ", table role=" << tableRole
                                                  << ", protocol=" << protocol);
                const auto role = Fixture::parseRoleAction(test.name);
                ASSERT_NE(role, Fixture::RoleAction::Invalid);
                const sai_object_id_t tamInt = 42;
                const auto rule = Fixture::makeAclRule(tamInt, protocol, role, tableRole);
                const auto &attrs = rule.entryAttrs;

                EXPECT_EQ(rule.actions[0], SAI_ACL_ACTION_TYPE_TAM_INT_OBJECT);
                ASSERT_EQ(rule.actionCount, tableRole && test.tableAction ? 2u : 1u);
                if (rule.actionCount == 2)
                {
                    EXPECT_EQ(rule.actions[1], test.tableAction);
                }

                ASSERT_EQ(rule.entryAttrCount, 4u + (protocol >= 0 ? 1u : 0u) +
                                               (test.entryAction ? 1u : 0u));
                size_t next = 3;
                if (protocol >= 0)
                {
                    const auto &match = attrs[next++];
                    EXPECT_EQ(match.id, SAI_ACL_ENTRY_ATTR_FIELD_IP_PROTOCOL);
                    EXPECT_TRUE(match.value.aclfield.enable);
                    EXPECT_EQ(match.value.aclfield.data.u8, protocol);
                    EXPECT_EQ(match.value.aclfield.mask.u8, 0xff);
                }

                const auto &binding = attrs[next++];
                EXPECT_EQ(binding.id, SAI_ACL_ENTRY_ATTR_ACTION_TAM_INT_OBJECT);
                EXPECT_TRUE(binding.value.aclaction.enable);
                EXPECT_EQ(binding.value.aclaction.parameter.oid, tamInt);
                if (test.entryAction)
                {
                    const auto &action = attrs[next];
                    EXPECT_EQ(action.id, test.entryAction);
                    EXPECT_TRUE(action.value.aclaction.enable);
                    EXPECT_TRUE(action.value.aclaction.parameter.booldata);
                }
            }
        }
    }

    EXPECT_EQ(Fixture::parseRoleAction(""), Fixture::RoleAction::Invalid);
    EXPECT_EQ(Fixture::parseRoleAction("replace"), Fixture::RoleAction::Invalid);
}

extern sai_tam_api_t *sai_tam_api;
extern sai_acl_api_t *sai_acl_api;
extern sai_switch_api_t *sai_switch_api;
extern sai_port_api_t *sai_port_api;
extern sai_samplepacket_api_t *sai_samplepacket_api;
extern sai_object_id_t gSwitchId;

namespace
{
class TamIntGraphTest : public ::testing::Test
{
protected:
    using Fixture = TamIntExperimentOrch;
    static constexpr sai_object_id_t reportId = 101;
    static constexpr sai_object_id_t sampleId = 102;
    static constexpr sai_object_id_t intId = 103;
    static constexpr sai_object_id_t tableId = 104;
    static constexpr sai_object_id_t entryId = 105;
    static constexpr sai_object_id_t ingressPort = 106;

    static TamIntGraphTest *active;
    sai_tam_api_t tam{};
    sai_acl_api_t acl{};
    sai_switch_api_t sw{};
    sai_port_api_t port{};
    sai_samplepacket_api_t sample{};
    sai_tam_api_t *oldTam = sai_tam_api;
    sai_acl_api_t *oldAcl = sai_acl_api;
    sai_switch_api_t *oldSwitch = sai_switch_api;
    sai_port_api_t *oldPort = sai_port_api;
    sai_samplepacket_api_t *oldSample = sai_samplepacket_api;
    Fixture::Graph graph;
    Port trackedPort;
    std::vector<sai_object_id_t> expectedInPorts;
    sai_status_t portGetStatus = SAI_STATUS_ATTR_NOT_IMPLEMENTED_0;
    sai_status_t boundPortGetStatus = SAI_STATUS_ATTR_NOT_IMPLEMENTED_0;
    std::vector<std::string> calls;
    std::string failAt;
    sai_status_t failureStatus = SAI_STATUS_FAILURE;
    sai_object_id_t boundAcl = SAI_NULL_OBJECT_ID;
    bool usePort = true;
    bool useExtension = true;
    uint32_t rate = 1;
    Fixture::BindOrder order = Fixture::BindOrder::BeforeEntry;

    static sai_status_t invoke(const char *name)
    {
        active->calls.emplace_back(name);
        return active->failAt == name ? active->failureStatus : SAI_STATUS_SUCCESS;
    }

    static sai_status_t createObject(const char *name, sai_object_id_t *oid, sai_object_id_t value)
    {
        // sairedis may populate the output VID even when create fails.
        *oid = value;
        return invoke(name);
    }

    static const sai_attribute_t *find(uint32_t count, const sai_attribute_t *attrs, sai_attr_id_t id)
    {
        const auto end = attrs + count;
        const auto attr = std::find_if(attrs, end, [id](const sai_attribute_t &item) { return item.id == id; });
        return attr == end ? nullptr : attr;
    }

    static sai_status_t readBinding(sai_attr_id_t id, uint32_t count, sai_attribute_t *attrs)
    {
        EXPECT_EQ(count, 1u);
        EXPECT_EQ(attrs[0].id, id);
        attrs[0].value.oid = active->boundAcl;
        return invoke("read_ingress_acl");
    }

    static sai_status_t writeBinding(sai_attr_id_t id, const sai_attribute_t *attr)
    {
        EXPECT_EQ(attr->id, id);
        EXPECT_TRUE(attr->value.oid == SAI_NULL_OBJECT_ID || attr->value.oid == tableId);
        auto status = invoke(attr->value.oid ? "bind_ingress_acl" : "unbind_ingress_acl");
        if (status == SAI_STATUS_SUCCESS)
            active->boundAcl = attr->value.oid;
        return status;
    }

    void SetUp() override
    {
        active = this;
        trackedPort.m_port_id = ingressPort;
        sai_tam_api = &tam;
        sai_acl_api = &acl;
        sai_switch_api = &sw;
        sai_port_api = &port;
        sai_samplepacket_api = &sample;

        port.get_port_attribute = [](sai_object_id_t oid, uint32_t count, sai_attribute_t *attrs) {
            EXPECT_TRUE(active->usePort);
            EXPECT_EQ(oid, ingressPort);
            const auto status = active->boundAcl == SAI_NULL_OBJECT_ID ?
                                active->portGetStatus : active->boundPortGetStatus;
            if (status != SAI_STATUS_SUCCESS)
            {
                invoke("read_ingress_acl");
                return status;
            }
            return readBinding(SAI_PORT_ATTR_INGRESS_ACL, count, attrs);
        };
        port.set_port_attribute = [](sai_object_id_t oid, const sai_attribute_t *attr) {
            EXPECT_TRUE(active->usePort);
            EXPECT_EQ(oid, ingressPort);
            return writeBinding(SAI_PORT_ATTR_INGRESS_ACL, attr);
        };
        sw.get_switch_attribute = [](sai_object_id_t oid, uint32_t count, sai_attribute_t *attrs) {
            EXPECT_FALSE(active->usePort);
            EXPECT_EQ(oid, gSwitchId);
            return readBinding(SAI_SWITCH_ATTR_INGRESS_ACL, count, attrs);
        };
        sw.set_switch_attribute = [](sai_object_id_t oid, const sai_attribute_t *attr) {
            EXPECT_FALSE(active->usePort);
            EXPECT_EQ(oid, gSwitchId);
            return writeBinding(SAI_SWITCH_ATTR_INGRESS_ACL, attr);
        };
        tam.create_tam_report = [](sai_object_id_t *oid, sai_object_id_t, uint32_t, const sai_attribute_t *) {
            return createObject("create_tam_report", oid, reportId);
        };
        sample.create_samplepacket = [](sai_object_id_t *oid, sai_object_id_t, uint32_t count,
                                        const sai_attribute_t *attrs) {
            EXPECT_EQ(count, 3u);
            const auto type = find(count, attrs, SAI_SAMPLEPACKET_ATTR_TYPE);
            const auto mode = find(count, attrs, SAI_SAMPLEPACKET_ATTR_MODE);
            const auto rateAttr = find(count, attrs, SAI_SAMPLEPACKET_ATTR_SAMPLE_RATE);
            EXPECT_TRUE(type && type->value.s32 == SAI_SAMPLEPACKET_TYPE_SLOW_PATH);
            EXPECT_TRUE(mode && mode->value.s32 == SAI_SAMPLEPACKET_MODE_EXCLUSIVE);
            EXPECT_TRUE(rateAttr && rateAttr->value.u32 == active->rate);
            return createObject("create_samplepacket", oid, sampleId);
        };
        tam.create_tam_int = [](sai_object_id_t *oid, sai_object_id_t, uint32_t count,
                                const sai_attribute_t *attrs) {
            const auto protocol = find(count, attrs, SAI_TAM_INT_ATTR_INT_PRESENCE_L3_PROTOCOL);
            const auto eappReport = find(count, attrs, SAI_TAM_INT_ATTR_EXTENSIONS_REPORT_ID);
            const auto sampler = find(count, attrs, SAI_TAM_INT_ATTR_INGRESS_SAMPLEPACKET_ENABLE);
            EXPECT_TRUE(protocol && protocol->value.u8 == 253);
            EXPECT_EQ(eappReport != nullptr, active->useExtension);
            EXPECT_EQ(sampler != nullptr, active->rate != 0);
            if (sampler)
            {
                EXPECT_EQ(sampler->value.oid, sampleId);
            }
            return createObject("create_tam_int", oid, intId);
        };
        acl.create_acl_table = [](sai_object_id_t *oid, sai_object_id_t, uint32_t count,
                                  const sai_attribute_t *attrs) {
            const auto points = find(count, attrs, SAI_ACL_TABLE_ATTR_ACL_BIND_POINT_TYPE_LIST);
            const auto actions = find(count, attrs, SAI_ACL_TABLE_ATTR_ACL_ACTION_TYPE_LIST);
            const auto expected = active->usePort ? SAI_ACL_BIND_POINT_TYPE_PORT : SAI_ACL_BIND_POINT_TYPE_SWITCH;
            EXPECT_TRUE(points && points->value.s32list.count == 1 && points->value.s32list.list[0] == expected);
            EXPECT_TRUE(actions && actions->value.s32list.count == 1 &&
                        actions->value.s32list.list[0] == SAI_ACL_ACTION_TYPE_TAM_INT_OBJECT);
            EXPECT_EQ(count, active->expectedInPorts.empty() ? 4u : 5u);
            const auto inPorts = find(count, attrs, SAI_ACL_TABLE_ATTR_FIELD_IN_PORTS);
            EXPECT_EQ(inPorts != nullptr, !active->expectedInPorts.empty());
            if (inPorts)
            {
                EXPECT_TRUE(inPorts->value.booldata);
            }
            return createObject("create_acl_table", oid, tableId);
        };
        acl.create_acl_entry = [](sai_object_id_t *oid, sai_object_id_t, uint32_t count,
                                  const sai_attribute_t *attrs) {
            const auto table = find(count, attrs, SAI_ACL_ENTRY_ATTR_TABLE_ID);
            const auto match = find(count, attrs, SAI_ACL_ENTRY_ATTR_FIELD_IP_PROTOCOL);
            EXPECT_TRUE(table && table->value.oid == tableId);
            EXPECT_TRUE(match && match->value.aclfield.data.u8 == 17);
            EXPECT_EQ(active->boundAcl,
                      active->order == Fixture::BindOrder::BeforeEntry ? tableId : SAI_NULL_OBJECT_ID);
            EXPECT_EQ(count, active->expectedInPorts.empty() ? 6u : 7u);
            const auto inPorts = find(count, attrs, SAI_ACL_ENTRY_ATTR_FIELD_IN_PORTS);
            EXPECT_EQ(inPorts != nullptr, !active->expectedInPorts.empty());
            if (inPorts)
            {
                EXPECT_TRUE(inPorts->value.aclfield.enable);
                const auto &list = inPorts->value.aclfield.data.objlist;
                EXPECT_EQ(list.count, active->expectedInPorts.size());
                EXPECT_NE(list.list, nullptr);
                if (list.list && list.count == active->expectedInPorts.size())
                {
                    EXPECT_TRUE(std::equal(list.list, list.list + list.count, active->expectedInPorts.begin()));
                }
            }
            return createObject("create_acl_entry", oid, entryId);
        };
        acl.remove_acl_entry = [](sai_object_id_t oid) {
            EXPECT_EQ(oid, entryId);
            return invoke("remove_acl_entry");
        };
        acl.remove_acl_table = [](sai_object_id_t oid) {
            EXPECT_EQ(oid, tableId);
            return invoke("remove_acl_table");
        };
        tam.remove_tam_int = [](sai_object_id_t oid) {
            EXPECT_EQ(oid, intId);
            return invoke("remove_tam_int");
        };
        sample.remove_samplepacket = [](sai_object_id_t oid) {
            EXPECT_EQ(oid, sampleId);
            return invoke("remove_samplepacket");
        };
        tam.remove_tam_report = [](sai_object_id_t oid) {
            EXPECT_EQ(oid, reportId);
            return invoke("remove_tam_report");
        };
    }

    void TearDown() override
    {
        sai_tam_api = oldTam;
        sai_acl_api = oldAcl;
        sai_switch_api = oldSwitch;
        sai_port_api = oldPort;
        sai_samplepacket_api = oldSample;
        active = nullptr;
    }

    Fixture::Result apply(Fixture::Result &cleanup, const std::string *inPorts = nullptr)
    {
        return graph.apply("test", SAI_TAM_REPORT_TYPE_VENDOR_EXTN, 34, 253, 17, useExtension,
                           Fixture::RoleAction::Insert, false, usePort ? &trackedPort : nullptr,
                           rate, order, inPorts, [](const std::string &name, Port &port) {
                               if (name == "Ethernet11")
                               {
                                   port.m_type = Port::PHY;
                                   port.m_port_id = ingressPort;
                                   return true;
                               }
                               if (name == "Ethernet112")
                               {
                                   port.m_type = Port::PHY;
                                   port.m_port_id = 107;
                                   return true;
                               }
                               if (name == "PortChannel1")
                               {
                                   port.m_type = Port::LAG;
                                   port.m_port_id = 108;
                                   return true;
                               }
                               return false;
                           }, cleanup);
    }

    Fixture::Result remove()
    {
        return graph.remove("test", usePort ? &trackedPort : nullptr);
    }

    void expectEmpty() const
    {
        EXPECT_EQ(graph.report, SAI_NULL_OBJECT_ID);
        EXPECT_EQ(graph.sampler, SAI_NULL_OBJECT_ID);
        EXPECT_EQ(graph.tamInt, SAI_NULL_OBJECT_ID);
        EXPECT_EQ(graph.table, SAI_NULL_OBJECT_ID);
        EXPECT_EQ(graph.entry, SAI_NULL_OBJECT_ID);
        EXPECT_EQ(graph.port, SAI_NULL_OBJECT_ID);
    }
};

TamIntGraphTest *TamIntGraphTest::active = nullptr;
constexpr sai_object_id_t TamIntGraphTest::reportId;
constexpr sai_object_id_t TamIntGraphTest::sampleId;
constexpr sai_object_id_t TamIntGraphTest::intId;
constexpr sai_object_id_t TamIntGraphTest::tableId;
constexpr sai_object_id_t TamIntGraphTest::entryId;
constexpr sai_object_id_t TamIntGraphTest::ingressPort;

const std::vector<std::string> createCalls = {
    "create_tam_report", "create_samplepacket", "create_tam_int",
    "create_acl_table", "bind_ingress_acl", "create_acl_entry",
};

const std::vector<std::string> removeCalls = {
    "unbind_ingress_acl", "remove_acl_entry", "remove_acl_table",
    "remove_tam_int", "remove_samplepacket", "remove_tam_report",
};

std::vector<std::string> createCallsFor(TamIntExperimentOrch::BindOrder order)
{
    auto calls = createCalls;
    if (order == TamIntExperimentOrch::BindOrder::AfterEntry)
        std::iter_swap(calls.end() - 2, calls.end() - 1);
    return calls;
}

TEST_F(TamIntGraphTest, PortSamplerCreateAndDeleteOrder)
{
    for (const auto variant : {Fixture::BindOrder::BeforeEntry, Fixture::BindOrder::AfterEntry})
    {
        order = variant;
        calls.clear();
        Fixture::Result cleanup{"none", SAI_STATUS_SUCCESS};
        const auto result = apply(cleanup);
        ASSERT_EQ(result.status, SAI_STATUS_SUCCESS);
        const auto expected = createCallsFor(order);
        EXPECT_STREQ(result.stage, expected.back().c_str());
        EXPECT_EQ(calls, expected);
        EXPECT_EQ(graph.port, ingressPort);
        EXPECT_EQ(graph.sampler, sampleId);
        EXPECT_EQ(boundAcl, tableId);

        calls.clear();
        EXPECT_EQ(remove().status, SAI_STATUS_SUCCESS);
        EXPECT_EQ(calls, removeCalls);
        EXPECT_EQ(boundAcl, SAI_NULL_OBJECT_ID);
        expectEmpty();
    }
}

TEST_F(TamIntGraphTest, CreateFailureRollsBackAtEveryStageInBothOrders)
{
    const std::vector<std::string> tableRollback = {
        "remove_acl_table", "remove_tam_int", "remove_samplepacket", "remove_tam_report",
    };
    for (const auto variant : {Fixture::BindOrder::BeforeEntry, Fixture::BindOrder::AfterEntry})
    {
        order = variant;
        auto create = createCallsFor(order);
        std::vector<std::vector<std::string>> rollback = {
            {}, {"remove_tam_report"}, {"remove_samplepacket", "remove_tam_report"},
            {"remove_tam_int", "remove_samplepacket", "remove_tam_report"},
            tableRollback, tableRollback,
        };
        if (order == Fixture::BindOrder::BeforeEntry)
        {
            rollback.back().insert(rollback.back().begin(), "unbind_ingress_acl");
        }
        else
        {
            rollback.back().insert(rollback.back().begin(), "remove_acl_entry");
        }
        ASSERT_EQ(rollback.size(), create.size());
        for (size_t stage = 0; stage < create.size(); ++stage)
        {
            SCOPED_TRACE(create[stage]);
            Fixture::Result cleanup{"none", SAI_STATUS_FAILURE};
            failAt = create[stage];
            calls.clear();

            const auto result = apply(cleanup);
            EXPECT_STREQ(result.stage, failAt.c_str());
            EXPECT_EQ(result.status, SAI_STATUS_FAILURE);
            EXPECT_EQ(cleanup.status, SAI_STATUS_SUCCESS);
            std::vector<std::string> expected(create.begin(), create.begin() +
                                               static_cast<std::ptrdiff_t>(stage + 1));
            expected.insert(expected.end(), rollback[stage].begin(), rollback[stage].end());
            EXPECT_EQ(calls, expected);
            EXPECT_EQ(boundAcl, SAI_NULL_OBJECT_ID);
            expectEmpty();
        }
    }
}

TEST_F(TamIntGraphTest, CleanupCanRetryEveryFailureStageInBothOrders)
{
    for (const auto variant : {Fixture::BindOrder::BeforeEntry, Fixture::BindOrder::AfterEntry})
    {
        order = variant;
        for (size_t stage = 0; stage < removeCalls.size(); ++stage)
        {
            SCOPED_TRACE(removeCalls[stage]);
            Fixture::Result cleanup{"none", SAI_STATUS_SUCCESS};
            ASSERT_EQ(apply(cleanup).status, SAI_STATUS_SUCCESS);
            failAt = removeCalls[stage];
            calls.clear();
            const auto result = remove();
            EXPECT_STREQ(result.stage, failAt.c_str());
            EXPECT_EQ(result.status, SAI_STATUS_FAILURE);
            const auto end = removeCalls.begin() + static_cast<std::ptrdiff_t>(stage + 1);
            EXPECT_EQ(calls, (std::vector<std::string>(removeCalls.begin(), end)));

            failAt.clear();
            calls.clear();
            ASSERT_EQ(remove().status, SAI_STATUS_SUCCESS);
            EXPECT_EQ(calls, (std::vector<std::string>(
                removeCalls.begin() + static_cast<std::ptrdiff_t>(stage), removeCalls.end())));
            EXPECT_EQ(boundAcl, SAI_NULL_OBJECT_ID);
            expectEmpty();
        }
    }
}

TEST_F(TamIntGraphTest, ItemNotFoundStopsCleanupAndReportsRawStatuses)
{
    for (const auto variant : {Fixture::BindOrder::BeforeEntry, Fixture::BindOrder::AfterEntry})
    {
        order = variant;
        Fixture::Result cleanup{"none", SAI_STATUS_SUCCESS};
        ASSERT_EQ(apply(cleanup).status, SAI_STATUS_SUCCESS);
        failAt = "remove_acl_entry";
        failureStatus = SAI_STATUS_ITEM_NOT_FOUND;
        calls.clear();

        const auto result = remove();
        EXPECT_STREQ(result.stage, "remove_acl_entry");
        EXPECT_EQ(result.status, SAI_STATUS_ITEM_NOT_FOUND);
        EXPECT_EQ(calls, (std::vector<std::string>{"unbind_ingress_acl", "remove_acl_entry"}));
        ASSERT_EQ(result.cleanupSteps.size(), calls.size());
        for (size_t step = 0; step < calls.size(); ++step)
        {
            EXPECT_EQ(result.cleanupSteps[step].stage, calls[step]);
            EXPECT_EQ(result.cleanupSteps[step].status,
                      step == calls.size() - 1 ? SAI_STATUS_ITEM_NOT_FOUND : SAI_STATUS_SUCCESS);
        }
        EXPECT_EQ(boundAcl, SAI_NULL_OBJECT_ID);
        EXPECT_EQ(graph.entry, entryId);
        EXPECT_EQ(graph.table, tableId);
        EXPECT_EQ(graph.tamInt, intId);
        EXPECT_EQ(graph.sampler, sampleId);
        EXPECT_EQ(graph.report, reportId);

        failAt.clear();
        ASSERT_EQ(remove().status, SAI_STATUS_SUCCESS);
        expectEmpty();
    }
}

TEST_F(TamIntGraphTest, CreatesWhenPortGetterIsNotImplemented)
{
    Fixture::Result cleanup{"none", SAI_STATUS_SUCCESS};
    ASSERT_EQ(apply(cleanup).status, SAI_STATUS_SUCCESS);
    EXPECT_EQ(calls, createCalls);
    EXPECT_EQ(boundAcl, tableId);
    EXPECT_EQ(remove().status, SAI_STATUS_SUCCESS);
}

TEST_F(TamIntGraphTest, DeletesWhenPortGetterIsNotImplemented)
{
    portGetStatus = SAI_STATUS_SUCCESS;
    Fixture::Result cleanup{"none", SAI_STATUS_SUCCESS};
    ASSERT_EQ(apply(cleanup).status, SAI_STATUS_SUCCESS);
    calls.clear();

    EXPECT_EQ(remove().status, SAI_STATUS_SUCCESS);
    EXPECT_EQ(calls, removeCalls);
    EXPECT_EQ(boundAcl, SAI_NULL_OBJECT_ID);
    expectEmpty();
}

TEST_F(TamIntGraphTest, RefusesAnOccupiedPortBeforeCreatingObjects)
{
    boundAcl = 999;
    for (bool existingGroup : {true, false})
    {
        SCOPED_TRACE(existingGroup);
        trackedPort.m_ingress_acl_table_group_id = existingGroup ? 999 : SAI_NULL_OBJECT_ID;
        if (!existingGroup)
            trackedPort.m_ingress_acl_tables_uset.insert(998);

        Fixture::Result cleanup{"none", SAI_STATUS_SUCCESS};
        const auto result = apply(cleanup);
        EXPECT_STREQ(result.stage, "port_ingress_acl_busy");
        EXPECT_EQ(result.status, SAI_STATUS_OBJECT_IN_USE);
        EXPECT_TRUE(calls.empty());
        EXPECT_EQ(boundAcl, 999u);
        expectEmpty();
    }
}

TEST_F(TamIntGraphTest, EntryFailureAfterBindUnbindsAndRemovesCreatedObjects)
{
    portGetStatus = SAI_STATUS_SUCCESS;
    failAt = "create_acl_entry";
    Fixture::Result cleanup{"none", SAI_STATUS_FAILURE};

    const auto result = apply(cleanup);
    EXPECT_STREQ(result.stage, "create_acl_entry");
    EXPECT_EQ(result.status, SAI_STATUS_FAILURE);
    EXPECT_EQ(cleanup.status, SAI_STATUS_SUCCESS);
    auto expected = createCalls;
    expected.insert(expected.end(), {"unbind_ingress_acl", "remove_acl_table", "remove_tam_int",
                                     "remove_samplepacket", "remove_tam_report"});
    EXPECT_EQ(calls, expected);
    EXPECT_EQ(boundAcl, SAI_NULL_OBJECT_ID);
    expectEmpty();
}

TEST_F(TamIntGraphTest, CleanupPreservesAnIngressGroupAddedAfterTheFixtureBind)
{
    Fixture::Result cleanup{"none", SAI_STATUS_SUCCESS};
    ASSERT_EQ(apply(cleanup).status, SAI_STATUS_SUCCESS);
    trackedPort.m_ingress_acl_table_group_id = 999;
    boundAcl = 999;
    calls.clear();

    const auto result = remove();
    EXPECT_STREQ(result.stage, "port_ingress_acl_busy");
    EXPECT_EQ(result.status, SAI_STATUS_OBJECT_IN_USE);
    EXPECT_TRUE(calls.empty());
    EXPECT_EQ(boundAcl, 999u);
    EXPECT_EQ(graph.entry, entryId);
    EXPECT_EQ(graph.table, tableId);
}

TEST_F(TamIntGraphTest, SwitchBindWithoutSamplingOrExtension)
{
    usePort = false;
    useExtension = false;
    rate = 0;
    Fixture::Result cleanup{"none", SAI_STATUS_SUCCESS};
    ASSERT_EQ(apply(cleanup).status, SAI_STATUS_SUCCESS);
    auto expected = createCalls;
    expected.erase(expected.begin() + 1);
    expected.insert(expected.begin(), "read_ingress_acl");
    EXPECT_EQ(calls, expected);
    EXPECT_EQ(graph.sampler, SAI_NULL_OBJECT_ID);

    calls.clear();
    EXPECT_EQ(remove().status, SAI_STATUS_SUCCESS);
    expected = removeCalls;
    expected.erase(expected.begin() + 4);
    expected.insert(expected.begin(), "read_ingress_acl");
    EXPECT_EQ(calls, expected);
    expectEmpty();
}

TEST_F(TamIntGraphTest, PortBindWithoutSampling)
{
    rate = 0;
    Fixture::Result cleanup{"none", SAI_STATUS_SUCCESS};
    ASSERT_EQ(apply(cleanup).status, SAI_STATUS_SUCCESS);
    auto expected = createCalls;
    expected.erase(expected.begin() + 1);
    EXPECT_EQ(calls, expected);
    EXPECT_EQ(graph.port, ingressPort);
    EXPECT_EQ(graph.sampler, SAI_NULL_OBJECT_ID);
    EXPECT_EQ(boundAcl, tableId);
    EXPECT_EQ(remove().status, SAI_STATUS_SUCCESS);
    EXPECT_EQ(boundAcl, SAI_NULL_OBJECT_ID);
    expectEmpty();
}

TEST_F(TamIntGraphTest, SamplerRemainsInCreateListWithoutReportExtension)
{
    useExtension = false;
    Fixture::Result cleanup{"none", SAI_STATUS_SUCCESS};
    ASSERT_EQ(apply(cleanup).status, SAI_STATUS_SUCCESS);
    EXPECT_EQ(calls, createCalls);
    EXPECT_EQ(graph.sampler, sampleId);
    EXPECT_EQ(remove().status, SAI_STATUS_SUCCESS);
    expectEmpty();
}

TEST_F(TamIntGraphTest, SwitchBindWithOneOrTwoInPortsAndDelete)
{
    usePort = false;
    const auto expectedCreate = createCallsFor(order);
    for (const std::string nameList : {"Ethernet11", "Ethernet112,Ethernet11"})
    {
        SCOPED_TRACE(nameList);
        expectedInPorts = nameList == "Ethernet11" ?
                          std::vector<sai_object_id_t>{ingressPort} :
                          std::vector<sai_object_id_t>{107, ingressPort};
        calls.clear();
        Fixture::Result cleanup{"none", SAI_STATUS_SUCCESS};
        ASSERT_EQ(apply(cleanup, &nameList).status, SAI_STATUS_SUCCESS);
        auto expected = expectedCreate;
        expected.insert(expected.begin(), "read_ingress_acl");
        EXPECT_EQ(calls, expected);
        EXPECT_EQ(graph.port, SAI_NULL_OBJECT_ID);
        EXPECT_EQ(boundAcl, tableId);

        calls.clear();
        ASSERT_EQ(remove().status, SAI_STATUS_SUCCESS);
        expected = removeCalls;
        expected.insert(expected.begin(), "read_ingress_acl");
        EXPECT_EQ(calls, expected);
        EXPECT_EQ(boundAcl, SAI_NULL_OBJECT_ID);
        expectEmpty();
    }
}

TEST_F(TamIntGraphTest, RefusesInvalidInPortsBeforeCreatingObjects)
{
    usePort = false;
    for (const std::string nameList : {"Ethernet999", "Ethernet11,PortChannel1",
                                       "Ethernet11,Ethernet11", "", ",Ethernet11",
                                       "Ethernet11,,Ethernet112", "Ethernet11,"})
    {
        SCOPED_TRACE(nameList);
        Fixture::Result cleanup{"none", SAI_STATUS_SUCCESS};
        const auto result = apply(cleanup, &nameList);
        EXPECT_STREQ(result.stage, "resolve_in_ports");
        EXPECT_EQ(result.status, SAI_STATUS_INVALID_PARAMETER);
        EXPECT_TRUE(calls.empty());
        EXPECT_EQ(boundAcl, SAI_NULL_OBJECT_ID);
        expectEmpty();
    }
}

TEST_F(TamIntGraphTest, RefusesInPortsWithPortBinding)
{
    const std::string nameList = "Ethernet11";
    Fixture::Result cleanup{"none", SAI_STATUS_SUCCESS};
    const auto result = apply(cleanup, &nameList);
    EXPECT_STREQ(result.stage, "conflicting_bind_ports");
    EXPECT_EQ(result.status, SAI_STATUS_INVALID_PARAMETER);
    EXPECT_TRUE(calls.empty());
    EXPECT_EQ(boundAcl, SAI_NULL_OBJECT_ID);
    expectEmpty();
}

TEST(TamIntExperimentOrchTest, BindOrderField)
{
    using Fixture = TamIntExperimentOrch;
    EXPECT_EQ(Fixture::parseBindOrder("before_entry"), Fixture::BindOrder::BeforeEntry);
    EXPECT_EQ(Fixture::parseBindOrder("after_entry"), Fixture::BindOrder::AfterEntry);
    EXPECT_EQ(Fixture::parseBindOrder(""), Fixture::BindOrder::Invalid);
    EXPECT_EQ(Fixture::parseBindOrder("other"), Fixture::BindOrder::Invalid);
}

TEST(TamIntExperimentOrchTest, SampleRateRange)
{
    uint32_t rate = 0;
    EXPECT_TRUE(TamIntExperimentOrch::parseSampleRate("0", rate));
    EXPECT_EQ(rate, 0u);
    EXPECT_TRUE(TamIntExperimentOrch::parseSampleRate("1", rate));
    EXPECT_EQ(rate, 1u);
    EXPECT_TRUE(TamIntExperimentOrch::parseSampleRate("2147483647", rate));
    EXPECT_EQ(rate, 2147483647u);
    EXPECT_FALSE(TamIntExperimentOrch::parseSampleRate("2147483648", rate));
    EXPECT_FALSE(TamIntExperimentOrch::parseSampleRate("4294967296", rate));
    EXPECT_FALSE(TamIntExperimentOrch::parseSampleRate("-1", rate));
    EXPECT_FALSE(TamIntExperimentOrch::parseSampleRate("", rate));
}
}
