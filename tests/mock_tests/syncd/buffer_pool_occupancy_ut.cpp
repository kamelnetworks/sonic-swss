#include <gtest/gtest.h>

#include "FlexCounter.h"
#include "MockableSaiInterface.h"
#include "NumberOidIndexGenerator.h"
#include "VirtualObjectIdManager.h"

namespace
{
constexpr auto occupancyStat = SAI_BUFFER_POOL_STAT_CURR_OCCUPANCY_BYTES;

class UnsupportedBufferPoolOccupancy : public testing::TestWithParam<bool>
{
};

TEST_P(UnsupportedBufferPoolOccupancy, DoesNotEnrollOrClear)
{
    const bool capabilityQueryAvailable = GetParam();
    auto vendor = std::make_shared<MockableSaiInterface>();
    auto switches = std::make_shared<sairedis::SwitchConfigContainer>();
    switches->insert(std::make_shared<sairedis::SwitchConfig>(0, "asic0"));
    sairedis::VirtualObjectIdManager ids(0, switches, std::make_shared<saimeta::NumberOidIndexGenerator>());
    const auto switchId = ids.allocateNewSwitchObjectId("asic0");
    const auto poolId = ids.allocateNewObjectId(SAI_OBJECT_TYPE_BUFFER_POOL, switchId);

    vendor->mock_switchIdQuery = [switchId](sai_object_id_t) { return switchId; };
    vendor->mock_queryStatsCapability = [=](sai_object_id_t querySwitch, sai_object_type_t type,
                                            sai_stat_capability_list_t *list) {
        EXPECT_EQ(querySwitch, switchId);
        EXPECT_EQ(type, SAI_OBJECT_TYPE_BUFFER_POOL);
        if (!capabilityQueryAvailable)
        {
            return SAI_STATUS_NOT_SUPPORTED;
        }
        if (list->count == 0)
        {
            list->count = 1;
            return SAI_STATUS_BUFFER_OVERFLOW;
        }
        list->list[0] = {occupancyStat, SAI_STATS_MODE_READ_AND_CLEAR};
        return SAI_STATUS_SUCCESS;
    };
    unsigned int readCalls = 0;
    vendor->mock_getStats = [&](sai_object_type_t type, sai_object_id_t oid, uint32_t count,
                                const sai_stat_id_t *stats, uint64_t *) {
        ++readCalls;
        EXPECT_EQ(type, SAI_OBJECT_TYPE_BUFFER_POOL);
        EXPECT_EQ(oid, poolId);
        EXPECT_EQ(count, 1u);
        EXPECT_EQ(stats[0], occupancyStat);
        return SAI_STATUS_NOT_SUPPORTED;
    };
    vendor->mock_clearStats = [](sai_object_type_t, sai_object_id_t, uint32_t, const sai_stat_id_t *) {
        ADD_FAILURE() << "Occupancy polling must never clear stats";
        return SAI_STATUS_FAILURE;
    };

    syncd::FlexCounter poller("BUFFER_POOL_OCCUPANCY_STAT_COUNTER", vendor, "COUNTERS_DB");
    poller.addCounterPlugin({{POLL_INTERVAL_FIELD, "50"},
                             {FLEX_COUNTER_STATUS_FIELD, "enable"},
                             {STATS_MODE_FIELD, STATS_MODE_READ}});
    poller.addCounter(poolId, poolId, {{BUFFER_POOL_COUNTER_ID_LIST, "SAI_BUFFER_POOL_STAT_CURR_OCCUPANCY_BYTES"},
                                       {STATS_MODE_FIELD, STATS_MODE_READ}});

    EXPECT_TRUE(poller.isEmpty());
    EXPECT_EQ(readCalls, capabilityQueryAvailable ? 0u : 1u);
}

INSTANTIATE_TEST_SUITE_P(CapabilityQuery, UnsupportedBufferPoolOccupancy, testing::Bool());
}

int main(int argc, char **argv)
{
    testing::InitGoogleTest(&argc, argv);
    swss::SonicDBConfig::initialize("database_config.json");
    return RUN_ALL_TESTS();
}
