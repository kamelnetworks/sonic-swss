#define protected public
#include "orch.h"
#undef protected
#include "portmgr.h"
#include "gtest/gtest.h"
#include "mock_table.h"
#include "redisutility.h"

extern std::vector<std::string> mockCallArgs;
extern int mockCmdReturn;
extern std::string mockCmdStdcout;

namespace portmgr_ut
{
    using namespace swss;
    using namespace std;

    struct PortMgrTest : public ::testing::Test
    {
        shared_ptr<swss::DBConnector> m_app_db;
        shared_ptr<swss::DBConnector> m_config_db;
        shared_ptr<swss::DBConnector> m_state_db;
        shared_ptr<PortMgr> m_portMgr;
        PortMgrTest()
        {
            m_app_db = make_shared<swss::DBConnector>(
                "APPL_DB", 0);
            m_config_db = make_shared<swss::DBConnector>(
                "CONFIG_DB", 0);
            m_state_db = make_shared<swss::DBConnector>(
                "STATE_DB", 0);
        }

        void resetMockExec()
        {
            mockCallArgs.clear();
            mockCmdReturn = 0;
            mockCmdStdcout.clear();
        }

        virtual void SetUp() override
        {
            ::testing_db::reset();
            resetMockExec();
            vector<string> cfg_port_tables = {
                CFG_PORT_TABLE_NAME,
            };
            m_portMgr.reset(new PortMgr(m_config_db.get(), m_app_db.get(), m_state_db.get(), cfg_port_tables));
        }

        virtual void TearDown() override
        {
            resetMockExec();
        }
    };

    TEST_F(PortMgrTest, DoTask)
    {
        Table state_port_table(m_state_db.get(), STATE_PORT_TABLE_NAME);
        Table app_port_table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table cfg_port_table(m_config_db.get(), CFG_PORT_TABLE_NAME);

        // Port is not ready, verify that doTask does not handle port configuration
        
        cfg_port_table.set("Ethernet0", {
            {"speed", "100000"},
            {"index", "1"}
        });
        mockCallArgs.clear();
        m_portMgr->addExistingData(&cfg_port_table);
        m_portMgr->doTask();
        ASSERT_TRUE(mockCallArgs.empty());
        std::vector<FieldValueTuple> values;
        app_port_table.get("Ethernet0", values);
        auto value_opt = swss::fvsGetValue(values, "mtu", true);
        ASSERT_TRUE(value_opt);
        ASSERT_EQ(DEFAULT_MTU_STR, value_opt.get());
        value_opt = swss::fvsGetValue(values, "admin_status", true);
        ASSERT_TRUE(value_opt);
        ASSERT_EQ(DEFAULT_ADMIN_STATUS_STR, value_opt.get());
        value_opt = swss::fvsGetValue(values, "speed", true);
        ASSERT_TRUE(value_opt);
        ASSERT_EQ("100000", value_opt.get());
        value_opt = swss::fvsGetValue(values, "index", true);
        ASSERT_TRUE(value_opt);
        ASSERT_EQ("1", value_opt.get());

        // Set port state to ok, verify that doTask handle port configuration
        state_port_table.set("Ethernet0", {
            {"state", "ok"}
        });
        m_portMgr->doTask();
        ASSERT_EQ(size_t(2), mockCallArgs.size());
        ASSERT_EQ("/sbin/ip link set dev \"Ethernet0\" mtu \"9100\"", mockCallArgs[0]);
        ASSERT_EQ("/sbin/ip link set dev \"Ethernet0\" down", mockCallArgs[1]);
        
        // Set port admin_status, verify that it could override the default value
        cfg_port_table.set("Ethernet0", {
            {"admin_status", "up"}
        });
        m_portMgr->addExistingData(&cfg_port_table);
        m_portMgr->doTask();
        app_port_table.get("Ethernet0", values);
        value_opt = swss::fvsGetValue(values, "admin_status", true);
        ASSERT_TRUE(value_opt);
        ASSERT_EQ("up", value_opt.get());
    }

    // kamelnetworks/sonic-buildimage#284: portmgrd and teammgrd both used to
    // raise a LAG member. If portmgrd won the race, Linux refused the first
    // team enslave with EBUSY ("Device EthernetN is up. Set it down before
    // adding it as a team port"). Leave the kernel link down for configured
    // members; teammgrd applies the admin status after enslaving.
    TEST_F(PortMgrTest, ConfiguredLagMemberUpIsLeftToTeamMgr)
    {
        Table state_port_table(m_state_db.get(), STATE_PORT_TABLE_NAME);
        Table app_port_table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table cfg_port_table(m_config_db.get(), CFG_PORT_TABLE_NAME);
        Table cfg_lag_member_table(m_config_db.get(), CFG_LAG_MEMBER_TABLE_NAME);

        cfg_port_table.set("Ethernet0", {
            {"speed", "100000"},
            {"index", "1"},
            {"admin_status", "up"}
        });
        state_port_table.set("Ethernet0", {
            {"state", "ok"}
        });
        cfg_lag_member_table.set("PortChannel0001|Ethernet0", {});

        mockCallArgs.clear();
        mockCmdReturn = 0;
        mockCmdStdcout = "";
        m_portMgr->addExistingData(&cfg_port_table);
        m_portMgr->doTask();

        // MTU is still applied, but the netdev is not brought up.
        bool mtu_seen = false;
        bool up_seen = false;
        for (const auto &cmd : mockCallArgs)
        {
            if (cmd == "/sbin/ip link set dev \"Ethernet0\" mtu \"9100\"")
            {
                mtu_seen = true;
            }
            if (cmd == "/sbin/ip link set dev \"Ethernet0\" up")
            {
                up_seen = true;
            }
        }
        EXPECT_TRUE(mtu_seen) << "member MTU was not applied";
        EXPECT_FALSE(up_seen) << "unenslaved member was raised";

        // orchagent still sees the configured admin state.
        std::vector<FieldValueTuple> values;
        ASSERT_TRUE(app_port_table.get("Ethernet0", values));
        auto value_opt = swss::fvsGetValue(values, "admin_status", true);
        ASSERT_TRUE(value_opt);
        EXPECT_EQ("up", value_opt.get());

        resetMockExec();
    }

    // A member that is already enslaved by its configured LAG is not created
    // by teammgrd again when the CLI changes its admin state. portmgrd must
    // still apply admin up to the kernel netdev in that case.
    TEST_F(PortMgrTest, EnslavedLagMemberAdminUpIsApplied)
    {
        Table state_port_table(m_state_db.get(), STATE_PORT_TABLE_NAME);
        Table app_port_table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table cfg_port_table(m_config_db.get(), CFG_PORT_TABLE_NAME);
        Table cfg_lag_member_table(m_config_db.get(), CFG_LAG_MEMBER_TABLE_NAME);

        cfg_lag_member_table.set("PortChannel0001|Ethernet0", {});
        state_port_table.set("Ethernet0", {
            {"state", "ok"}
        });
        cfg_port_table.set("Ethernet0", {
            {"speed", "100000"},
            {"index", "1"},
            {"admin_status", "down"}
        });

        mockCallArgs.clear();
        mockCmdReturn = 0;
        mockCmdStdcout = "";
        m_portMgr->addExistingData(&cfg_port_table);
        m_portMgr->doTask();

        // admin down is applied as before.
        bool down_seen = false;
        for (const auto &cmd : mockCallArgs)
        {
            if (cmd == "/sbin/ip link set dev \"Ethernet0\" down")
            {
                down_seen = true;
            }
        }
        ASSERT_TRUE(down_seen) << "admin down was not applied";

        // The member is still enslaved by its configured LAG. An admin up from
        // the CLI must reach the kernel; teammgrd ignores an already-enslaved
        // member, so deferring here would leave it down permanently.
        mockCallArgs.clear();
        mockCmdReturn = 0;
        mockCmdStdcout = "1: Ethernet0: <BROADCAST,MULTICAST,UP> mtu 9100 master PortChannel0001 state UP mode DEFAULT group default qlen 1000";
        cfg_port_table.set("Ethernet0", {
            {"admin_status", "up"}
        });
        m_portMgr->addExistingData(&cfg_port_table);
        m_portMgr->doTask();

        bool up_seen = false;
        for (const auto &cmd : mockCallArgs)
        {
            if (cmd == "/sbin/ip link set dev \"Ethernet0\" up")
            {
                up_seen = true;
            }
        }
        EXPECT_TRUE(up_seen) << "admin up on an enslaved LAG member was deferred";

        std::vector<FieldValueTuple> values;
        ASSERT_TRUE(app_port_table.get("Ethernet0", values));
        auto value_opt = swss::fvsGetValue(values, "admin_status", true);
        ASSERT_TRUE(value_opt);
        EXPECT_EQ("up", value_opt.get());

        resetMockExec();
    }

    // kamelnetworks/sonic-buildimage#12: the kernel refuses to change the MTU
    // of a PortChannel member (RTNETLINK answers: Operation not permitted).
    // portmgrd used to throw on that and supervisord then took the whole swss
    // container down with it. The MTU of a member follows its PortChannel
    // (teammgrd writes it to APP_DB), so the failed change must be logged and
    // dropped, not retried and never fatal.
    TEST_F(PortMgrTest, LagMemberMtuChangeIsNotFatal)
    {
        Table state_port_table(m_state_db.get(), STATE_PORT_TABLE_NAME);
        Table app_port_table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table cfg_port_table(m_config_db.get(), CFG_PORT_TABLE_NAME);

        // Port is created and ready, default MTU and admin status applied
        cfg_port_table.set("Ethernet0", {
            {"speed", "100000"},
            {"index", "1"}
        });
        state_port_table.set("Ethernet0", {
            {"state", "ok"}
        });
        mockCallArgs.clear();
        mockCmdReturn = 0;
        mockCmdStdcout = "";
        m_portMgr->addExistingData(&cfg_port_table);
        m_portMgr->doTask();
        ASSERT_EQ(size_t(2), mockCallArgs.size());
        ASSERT_EQ("/sbin/ip link set dev \"Ethernet0\" mtu \"9100\"", mockCallArgs[0]);

        // The port is now a PortChannel member and CONFIG_DB gets an MTU that
        // differs from the PortChannel's: ip(8) fails with exit status 2
        cfg_port_table.set("Ethernet0", {
            {"mtu", "9216"}
        });
        mockCallArgs.clear();
        mockCmdReturn = 2;
        mockCmdStdcout = "RTNETLINK answers: Operation not permitted";
        m_portMgr->addExistingData(&cfg_port_table);
        EXPECT_NO_THROW(m_portMgr->doTask());
        mockCmdReturn = 0;
        mockCmdStdcout = "";

        ASSERT_EQ(size_t(1), mockCallArgs.size());
        ASSERT_EQ("/sbin/ip link set dev \"Ethernet0\" mtu \"9216\"", mockCallArgs[0]);

        // APP_DB keeps the MTU the netdev really has
        std::vector<FieldValueTuple> values;
        app_port_table.get("Ethernet0", values);
        auto value_opt = swss::fvsGetValue(values, "mtu", true);
        ASSERT_TRUE(value_opt);
        ASSERT_EQ(DEFAULT_MTU_STR, value_opt.get());

        // The failed change is dropped, not retried
        mockCallArgs.clear();
        m_portMgr->doTask();
        ASSERT_TRUE(mockCallArgs.empty());
    }

    TEST_F(PortMgrTest, ConfigureDuringRetry)
    {
        Table state_port_table(m_state_db.get(), STATE_PORT_TABLE_NAME);
        Table app_port_table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table cfg_port_table(m_config_db.get(), CFG_PORT_TABLE_NAME);

        cfg_port_table.set("Ethernet0", {
            {"speed", "100000"},
            {"index", "1"}
        });

        mockCallArgs.clear();
        m_portMgr->addExistingData(&cfg_port_table);
        m_portMgr->doTask();
        ASSERT_TRUE(mockCallArgs.empty());

        cfg_port_table.set("Ethernet0", {
            {"speed", "50000"},
            {"index", "1"},
            {"mtu", "1518"},
            {"admin_status", "up"}
        });

        m_portMgr->addExistingData(&cfg_port_table);
        m_portMgr->doTask();
        ASSERT_TRUE(mockCallArgs.empty());

        state_port_table.set("Ethernet0", {
            {"state", "ok"}
        });
        m_portMgr->doTask();
        ASSERT_EQ(size_t(2), mockCallArgs.size());
        ASSERT_EQ("/sbin/ip link set dev \"Ethernet0\" mtu \"1518\"", mockCallArgs[0]);
        ASSERT_EQ("/sbin/ip link set dev \"Ethernet0\" up", mockCallArgs[1]);
    }

    TEST_F(PortMgrTest, ConfigurePortPTDefaultTimestampTemplate)
    {
        Table state_port_table(m_state_db.get(), STATE_PORT_TABLE_NAME);
        Table app_port_table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table cfg_port_table(m_config_db.get(), CFG_PORT_TABLE_NAME);

        // Port is not ready, verify that doTask does not handle port configuration

        cfg_port_table.set("Ethernet0", {
            {"speed", "100000"},
            {"index", "1"},
            {"pt_interface_id", "129"}
        });
        mockCallArgs.clear();
        m_portMgr->addExistingData(&cfg_port_table);
        m_portMgr->doTask();
        ASSERT_TRUE(mockCallArgs.empty());
        std::vector<FieldValueTuple> values;
        app_port_table.get("Ethernet0", values);
        auto value_opt = swss::fvsGetValue(values, "mtu", true);
        ASSERT_TRUE(value_opt);
        ASSERT_EQ(DEFAULT_MTU_STR, value_opt.get());
        value_opt = swss::fvsGetValue(values, "admin_status", true);
        ASSERT_TRUE(value_opt);
        ASSERT_EQ(DEFAULT_ADMIN_STATUS_STR, value_opt.get());
        value_opt = swss::fvsGetValue(values, "speed", true);
        ASSERT_TRUE(value_opt);
        ASSERT_EQ("100000", value_opt.get());
        value_opt = swss::fvsGetValue(values, "index", true);
        ASSERT_TRUE(value_opt);
        ASSERT_EQ("1", value_opt.get());
        value_opt = swss::fvsGetValue(values, "pt_interface_id", true);
        ASSERT_TRUE(value_opt);
        ASSERT_EQ("129", value_opt.get());
        value_opt = swss::fvsGetValue(values, "pt_timestamp_template", true);
        ASSERT_FALSE(value_opt);
    }

    TEST_F(PortMgrTest, ConfigurePortPTNonDefaultTimestampTemplate)
    {
        Table state_port_table(m_state_db.get(), STATE_PORT_TABLE_NAME);
        Table app_port_table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table cfg_port_table(m_config_db.get(), CFG_PORT_TABLE_NAME);

        // Port is not ready, verify that doTask does not handle port configuration

        cfg_port_table.set("Ethernet0", {
            {"speed", "100000"},
            {"index", "1"},
            {"pt_interface_id", "129"},
            {"pt_timestamp_template", "template2"}
        });
        mockCallArgs.clear();
        m_portMgr->addExistingData(&cfg_port_table);
        m_portMgr->doTask();
        ASSERT_TRUE(mockCallArgs.empty());
        std::vector<FieldValueTuple> values;
        app_port_table.get("Ethernet0", values);
        auto value_opt = swss::fvsGetValue(values, "mtu", true);
        ASSERT_TRUE(value_opt);
        ASSERT_EQ(DEFAULT_MTU_STR, value_opt.get());
        value_opt = swss::fvsGetValue(values, "admin_status", true);
        ASSERT_TRUE(value_opt);
        ASSERT_EQ(DEFAULT_ADMIN_STATUS_STR, value_opt.get());
        value_opt = swss::fvsGetValue(values, "speed", true);
        ASSERT_TRUE(value_opt);
        ASSERT_EQ("100000", value_opt.get());
        value_opt = swss::fvsGetValue(values, "index", true);
        ASSERT_TRUE(value_opt);
        ASSERT_EQ("1", value_opt.get());
        value_opt = swss::fvsGetValue(values, "pt_interface_id", true);
        ASSERT_TRUE(value_opt);
        ASSERT_EQ("129", value_opt.get());
        value_opt = swss::fvsGetValue(values, "pt_timestamp_template", true);
        ASSERT_TRUE(value_opt);
        ASSERT_EQ("template2", value_opt.get());
    }

    /* kamelnetworks/sonic-buildimage#224: DPB deletes a PortChannel member's
     * PORT row while teammgrd still has its LAG member DEL pending. teammgrd
     * then restores admin_status/mtu to APPL_DB after portmgrd deleted the
     * port, so orchagent never removes it. Portmgrd must keep the DEL pending
     * until teamsyncd has removed the member from APP_LAG_MEMBER_TABLE, and
     * then remove the row teammgrd re-created. */
    TEST_F(PortMgrTest, PortDeleteWaitsForLagMemberThenRemovesStaleSet)
    {
        Table state_port_table(m_state_db.get(), STATE_PORT_TABLE_NAME);
        Table app_port_table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table cfg_port_table(m_config_db.get(), CFG_PORT_TABLE_NAME);
        Table app_lag_member_table(m_app_db.get(), APP_LAG_MEMBER_TABLE_NAME);

        cfg_port_table.set("Ethernet0", {
            {"speed", "100000"},
            {"index", "1"}
        });
        state_port_table.set("Ethernet0", {
            {"state", "ok"}
        });
        m_portMgr->addExistingData(&cfg_port_table);
        m_portMgr->doTask();

        app_lag_member_table.set("PortChannel0001:Ethernet0", {
            {"status", "enabled"}
        });
        cfg_port_table.del("Ethernet0");

        auto consumer = dynamic_cast<Consumer *>(m_portMgr->getExecutor(CFG_PORT_TABLE_NAME));
        ASSERT_NE(consumer, nullptr);
        consumer->addToSync({{"Ethernet0", DEL_COMMAND, {}}});
        m_portMgr->doTask();

        // The member is still in APPL_DB, so the APPL PORT_TABLE DEL is deferred
        std::vector<FieldValueTuple> values;
        ASSERT_TRUE(app_port_table.get("Ethernet0", values));

        // teammgrd's removeLagMember() restores the deleted port after the
        // CONFIG_DB PORT row is gone: this is the stale SET after the DEL.
        app_port_table.set("Ethernet0", {
            {"admin_status", "down"},
            {"mtu", "9100"}
        });

        // teamsyncd has now removed the member; the deferred DEL must run and
        // take the stale row with it.
        app_lag_member_table.del("PortChannel0001:Ethernet0");
        m_portMgr->doTask();
        EXPECT_FALSE(app_port_table.get("Ethernet0", values));
        EXPECT_EQ(consumer->m_toSync.size(), 0);
    }

    TEST_F(PortMgrTest, PortDeleteSucceedsWhenNotPartOfLag)
    {
        Table state_port_table(m_state_db.get(), STATE_PORT_TABLE_NAME);
        Table app_port_table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table cfg_port_table(m_config_db.get(), CFG_PORT_TABLE_NAME);

        cfg_port_table.set("Ethernet0", {
            {"speed", "100000"},
            {"index", "1"}
        });
        state_port_table.set("Ethernet0", {
            {"state", "ok"}
        });
        m_portMgr->addExistingData(&cfg_port_table);
        m_portMgr->doTask();
        cfg_port_table.del("Ethernet0");

        auto consumer = dynamic_cast<Consumer *>(m_portMgr->getExecutor(CFG_PORT_TABLE_NAME));
        ASSERT_NE(consumer, nullptr);
        consumer->addToSync({{"Ethernet0", DEL_COMMAND, {}}});
        m_portMgr->doTask();

        std::vector<FieldValueTuple> values;
        EXPECT_FALSE(app_port_table.get("Ethernet0", values));
        EXPECT_EQ(consumer->m_toSync.size(), 0);
    }

    // kamelnetworks/sonic-buildimage#233: breakout children of Ethernet8
    // (Ethernet8..Ethernet11, index 3) sort lexicographically as Ethernet10,
    // Ethernet11, Ethernet8, Ethernet9 in Consumer::m_toSync. PortMgr must
    // publish them lowest first lane first so APPL_DB receives Ethernet8
    // before Ethernet10/11.
    TEST_F(PortMgrTest, BreakoutChildrenPublishedLowestLaneFirst)
    {
        Table state_port_table(m_state_db.get(), STATE_PORT_TABLE_NAME);
        Table app_port_table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table cfg_port_table(m_config_db.get(), CFG_PORT_TABLE_NAME);

        const vector<pair<string, string>> children = {
            { "Ethernet8",  "9"  },
            { "Ethernet9",  "10" },
            { "Ethernet10", "11" },
            { "Ethernet11", "12" },
        };

        for (const auto &c : children)
        {
            cfg_port_table.set(c.first, {
                {"lanes", c.second},
                {"index", "3"},
                {"speed", "10000"}
            });
            state_port_table.set(c.first, {
                {"state", "ok"}
            });
        }

        mockCallArgs.clear();
        m_portMgr->addExistingData(&cfg_port_table);
        m_portMgr->doTask();

        // Each ready port runs two ip commands (mtu + admin_status) in the
        // exact order PortMgr processes and publishes them.
        ASSERT_EQ(size_t(8), mockCallArgs.size());
        EXPECT_NE(mockCallArgs[0].find("\"Ethernet8\""), string::npos) << mockCallArgs[0];
        EXPECT_NE(mockCallArgs[2].find("\"Ethernet9\""), string::npos) << mockCallArgs[2];
        EXPECT_NE(mockCallArgs[4].find("\"Ethernet10\""), string::npos) << mockCallArgs[4];
        EXPECT_NE(mockCallArgs[6].find("\"Ethernet11\""), string::npos) << mockCallArgs[6];

        for (const auto &c : children)
        {
            std::vector<FieldValueTuple> values;
            app_port_table.get(c.first, values);
            auto lanes_opt = swss::fvsGetValue(values, "lanes", true);
            ASSERT_TRUE(lanes_opt) << c.first;
            EXPECT_EQ(c.second, lanes_opt.get());
        }
    }
}
