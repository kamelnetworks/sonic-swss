#include "ut_helper.h"
#include "mock_orchagent_main.h"
#include "mock_orch_test.h"
#include "portal.h"

#include <limits>
#include <string>

using namespace mock_orch_test;

namespace crmorch_test
{
    class CrmOrchTest : public MockOrchTest
    {
    protected:
        CrmOrch::CrmResourceEntry &aclCounterResource()
        {
            return Portal::CrmOrchInternal::getMutableResourceMap(gCrmOrch)
                .at(CrmResourceType::CRM_ACL_COUNTER);
        }

        CrmOrch::CrmResourceCounter &counter(CrmOrch::CrmResourceEntry &resource,
                                             const std::string &key)
        {
            return resource.countersMap[key];
        }

        static size_t countWarnings(const std::string &out, const std::string &needle)
        {
            size_t count = 0;
            for (size_t pos = out.find(needle); pos != std::string::npos;
                 pos = out.find(needle, pos + 1))
            {
                count++;
            }
            return count;
        }
    };

    TEST_F(CrmOrchTest, UnderflowedAvailableCountIsSkippedAndWarnedOnce)
    {
        auto &resource = aclCounterResource();
        resource.resStatus = CrmResourceStatus::CRM_RES_SUPPORTED;
        resource.thresholdType = CrmThresholdType::CRM_PERCENTAGE;
        resource.lowThreshold = 70;
        resource.highThreshold = 85;
        resource.invalidAvailableWarned = false;

        auto &cnt = counter(resource, "ACL_TABLE:test");
        cnt.usedCounter = 5;
        cnt.availableCounter = std::numeric_limits<uint32_t>::max() - 4; // -5 as int32
        cnt.exceededLogCounter = 0;

        const char *syslogStdout = std::getenv("SWSS_SYSLOG_STDOUT");
        swss::Logger::swssOutputNotify("orchagent", "STDERR");
        testing::internal::CaptureStderr();

        Portal::CrmOrchInternal::checkCrmThresholds(gCrmOrch);
        Portal::CrmOrchInternal::checkCrmThresholds(gCrmOrch);

        std::string out = testing::internal::GetCapturedStderr();
        swss::Logger::swssOutputNotify("orchagent",
            (syslogStdout != nullptr && std::string(syslogStdout) == "1") ? "STDOUT" : "SYSLOG");

        EXPECT_EQ(countWarnings(out, "has invalid available count"), 1U);
        EXPECT_EQ(cnt.exceededLogCounter, 0U);
        EXPECT_TRUE(resource.invalidAvailableWarned);
    }

    TEST_F(CrmOrchTest, ZeroTotalIsValidAndAvailableZeroIsPublished)
    {
        auto &resource = aclCounterResource();
        resource.resStatus = CrmResourceStatus::CRM_RES_SUPPORTED;
        resource.thresholdType = CrmThresholdType::CRM_PERCENTAGE;
        resource.lowThreshold = 70;
        resource.highThreshold = 85;
        resource.invalidAvailableWarned = false;

        auto &cnt = counter(resource, "ACL_TABLE:zero");
        cnt.usedCounter = 0;
        cnt.availableCounter = 0;
        cnt.exceededLogCounter = 0;

        const char *syslogStdout = std::getenv("SWSS_SYSLOG_STDOUT");
        swss::Logger::swssOutputNotify("orchagent", "STDERR");
        testing::internal::CaptureStderr();

        Portal::CrmOrchInternal::checkCrmThresholds(gCrmOrch);
        Portal::CrmOrchInternal::checkCrmThresholds(gCrmOrch);
        Portal::CrmOrchInternal::updateCrmCountersTable(gCrmOrch);

        std::string out = testing::internal::GetCapturedStderr();
        swss::Logger::swssOutputNotify("orchagent",
            (syslogStdout != nullptr && std::string(syslogStdout) == "1") ? "STDOUT" : "SYSLOG");

        EXPECT_EQ(countWarnings(out, "has invalid available count"), 0U);
        EXPECT_EQ(cnt.exceededLogCounter, 0U);
        EXPECT_FALSE(resource.invalidAvailableWarned);

        std::string value;
        EXPECT_TRUE(Portal::CrmOrchInternal::getCrmCounterValue(
            gCrmOrch, "ACL_TABLE:zero", "crm_stats_acl_counter_available", value));
        EXPECT_EQ(value, "0");
    }

    TEST_F(CrmOrchTest, InvalidSampleWithdrawsPreviousAvailability)
    {
        auto &resource = aclCounterResource();
        resource.resStatus = CrmResourceStatus::CRM_RES_SUPPORTED;
        const std::string key = "ACL_TABLE:invalid-sample";
        const std::string available = "crm_stats_acl_counter_available";
        const std::string used = "crm_stats_acl_counter_used";
        auto &cnt = counter(resource, key);
        cnt.usedCounter = 5;
        cnt.availableCounter = 22;
        auto publish = [&] { Portal::CrmOrchInternal::updateCrmCountersTable(gCrmOrch); };
        auto read = [&](const std::string &field, std::string &value) {
            return Portal::CrmOrchInternal::getCrmCounterValue(gCrmOrch, key, field, value);
        };

        std::string value;
        publish();
        ASSERT_TRUE(read(available, value));
        EXPECT_EQ(value, "22");

        cnt.availableCounter = std::numeric_limits<uint32_t>::max() - 4;
        publish();
        EXPECT_FALSE(read(available, value));
        ASSERT_TRUE(read(used, value));
        EXPECT_EQ(value, "5");

        cnt.availableCounter = 0;
        publish();
        ASSERT_TRUE(read(available, value));
        EXPECT_EQ(value, "0");
    }
}
