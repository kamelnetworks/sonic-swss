#include "gtest/gtest.h"

#include "drop_counter.h"
#include "mock_sai_capability_wrap.h"

extern sai_debug_counter_api_t *sai_debug_counter_api;

namespace
{

TEST(DropCounterTest, AdvertisesSupportedReasonsFromTheInstallMap)
{
    bool supportsCombinedReason = true;
    sai_enum_cap_ut::EnumValuesCapabilityOverrideGuard capability(
        [&](sai_object_id_t, sai_object_type_t objectType, sai_attr_id_t attrId, sai_s32_list_t *values) -> sai_status_t
        {
            EXPECT_EQ(objectType, SAI_OBJECT_TYPE_DEBUG_COUNTER);
            if (attrId == SAI_DEBUG_COUNTER_ATTR_IN_DROP_REASON_LIST)
            {
                values->list[0] = SAI_IN_DROP_REASON_FDB_UC_DISCARD;
                values->list[1] = SAI_IN_DROP_REASON_MPLS_MISS;
                values->list[2] = SAI_IN_DROP_REASON_FDB_AND_BLACKHOLE_DISCARDS;
                values->count = supportsCombinedReason ? 3 : 2;
            }
            else
            {
                EXPECT_EQ(attrId, SAI_DEBUG_COUNTER_ATTR_OUT_DROP_REASON_LIST);
                values->list[0] = SAI_OUT_DROP_REASON_EGRESS_VLAN_FILTER;
                values->list[1] = SAI_OUT_DROP_REASON_TUNNEL_LOOPBACK_PACKET_DROP;
                values->count = 2;
            }
            return SAI_STATUS_SUCCESS;
        });

    EXPECT_EQ((std::unordered_set<std::string>{"FDB_UC_DISCARD", "FDB_AND_BLACKHOLE_DISCARDS"}),
              DropCounter::getSupportedDropReasons(SAI_DEBUG_COUNTER_ATTR_IN_DROP_REASON_LIST));
    EXPECT_EQ((std::unordered_set<std::string>{"EGRESS_VLAN_FILTER"}),
              DropCounter::getSupportedDropReasons(SAI_DEBUG_COUNTER_ATTR_OUT_DROP_REASON_LIST));

    supportsCombinedReason = false;
    EXPECT_EQ((std::unordered_set<std::string>{"FDB_UC_DISCARD"}),
              DropCounter::getSupportedDropReasons(SAI_DEBUG_COUNTER_ATTR_IN_DROP_REASON_LIST));
}

class IngressDropCounterTest : public ::testing::TestWithParam<bool>
{
protected:
    void SetUp() override
    {
        originalApi = sai_debug_counter_api;
        sai_debug_counter_api = &api;
    }

    void TearDown() override
    {
        sai_debug_counter_api = originalApi;
    }

    sai_debug_counter_api_t api{};
    sai_debug_counter_api_t *originalApi = nullptr;
};

TEST_P(IngressDropCounterTest, ProgramsCombinedReasonAndReadsCounterIndex)
{
    api.create_debug_counter = [](sai_object_id_t *oid, sai_object_id_t, uint32_t count,
                                  const sai_attribute_t *attrs) -> sai_status_t
    {
        EXPECT_EQ(count, 2u);
        if (count != 2)
        {
            return SAI_STATUS_FAILURE;
        }
        EXPECT_EQ(attrs[0].id, SAI_DEBUG_COUNTER_ATTR_TYPE);
        EXPECT_EQ(attrs[0].value.s32, GetParam() ? SAI_DEBUG_COUNTER_TYPE_PORT_IN_DROP_REASONS
                                               : SAI_DEBUG_COUNTER_TYPE_SWITCH_IN_DROP_REASONS);
        EXPECT_EQ(attrs[1].id, SAI_DEBUG_COUNTER_ATTR_IN_DROP_REASON_LIST);
        EXPECT_EQ(attrs[1].value.s32list.count, 1u);
        if (attrs[1].value.s32list.count == 1)
        {
            EXPECT_EQ(attrs[1].value.s32list.list[0], SAI_IN_DROP_REASON_FDB_AND_BLACKHOLE_DISCARDS);
        }
        *oid = 1;
        return SAI_STATUS_SUCCESS;
    };
    api.get_debug_counter_attribute = [](sai_object_id_t oid, uint32_t count, sai_attribute_t *attrs) -> sai_status_t
    {
        EXPECT_EQ(oid, 1u);
        EXPECT_EQ(count, 1u);
        EXPECT_EQ(attrs[0].id, SAI_DEBUG_COUNTER_ATTR_INDEX);
        attrs[0].value.u32 = 1;
        return SAI_STATUS_SUCCESS;
    };
    api.remove_debug_counter = [](sai_object_id_t oid) -> sai_status_t
    {
        EXPECT_EQ(oid, 1u);
        return SAI_STATUS_SUCCESS;
    };

    const std::string reason = "FDB_AND_BLACKHOLE_DISCARDS";
    EXPECT_TRUE(DropCounter::isIngressDropReasonValid(reason));
    EXPECT_FALSE(DropCounter::isEgressDropReasonValid(reason));
    DropCounter counter("combined_fdb_discards", GetParam() ? PORT_INGRESS_DROPS : SWITCH_INGRESS_DROPS, {reason});
    EXPECT_EQ(counter.getDebugCounterSAIStat(), GetParam() ? "SAI_PORT_STAT_IN_CONFIGURED_DROP_REASONS_1_DROPPED_PKTS"
                                                          : "SAI_SWITCH_STAT_IN_CONFIGURED_DROP_REASONS_1_DROPPED_PKTS");
}

INSTANTIATE_TEST_SUITE_P(PortAndSwitch, IngressDropCounterTest, ::testing::Bool());

}
