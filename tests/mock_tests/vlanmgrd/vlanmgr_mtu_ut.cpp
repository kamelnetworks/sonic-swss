#include "gtest/gtest.h"
#include "../mock_table.h"
#include "macaddress.h"
#define private public
#define protected public
#include "warm_restart.h"
#include "vlanmgr.h"
#undef protected
#undef private

extern int (*callback)(const std::string &cmd, std::string &stdout);
extern std::vector<std::string> mockCallArgs;
extern swss::MacAddress gMacAddress;

namespace vlanmgr_mtu_ut
{
    using namespace swss;
    using namespace std;

    static const string VLAN = "Vlan100";
    static const string SET_MTU_CMD = "/sbin/ip link set Vlan100 mtu ";

    /* Exit status of "ip link set Vlan100 mtu ..." (the kernel refuses an mtu above the Bridge's) */
    static int mock_set_mtu_rc;
    /* Exit status of "ip link set Vlan100 address ..." */
    static int mock_set_mac_rc;
    /* Output of the read-only queries vlanmgrd makes before it cycles Vlan100 for a new MAC */
    static string mock_link_show_out;
    static string mock_addr_show_out;
    /* The MAC of Vlan100 as "ip -o link show" reports it, kept up to date by the address writes */
    static string mock_link_mac;
    static const string LINK_SHOW_CMD = "/sbin/ip -o link show dev \"Vlan100\"";
    static const string ADDR_SHOW_CMD = "/sbin/ip -6 -o address show dev \"Vlan100\" scope link";

    static int cb(const string &cmd, string &stdout)
    {
        mockCallArgs.push_back(cmd);
        if (cmd.find(SET_MTU_CMD) != string::npos && mock_set_mtu_rc != 0)
        {
            stdout = "RTNETLINK answers: Numerical result out of range";
            return mock_set_mtu_rc;
        }
        if (cmd == LINK_SHOW_CMD)
        {
            stdout = mock_link_show_out.empty()
                ? "7: Vlan100@Bridge: <BROADCAST,MULTICAST> mtu 9100 qdisc noqueue state DOWN mode DEFAULT group default qlen 1000\\"
                  "    link/ether " + mock_link_mac + " brd ff:ff:ff:ff:ff:ff\n"
                : mock_link_show_out;
            return 0;
        }
        if (cmd == ADDR_SHOW_CMD)
        {
            stdout = mock_addr_show_out;
            return 0;
        }
        const string addrCmd = "/sbin/ip link set Vlan100 address \"";
        if (cmd.find(addrCmd) != string::npos)
        {
            if (mock_set_mac_rc == 0)
            {
                mock_link_mac = cmd.substr(addrCmd.size(), 17);
            }
            return mock_set_mac_rc;
        }
        return 0;
    }

    /* The bridge's local entry for a VLAN interface MAC, as vlanmgrd runs it */
    static string fdbCmd(const string &op, const string &mac, int vlan = 100)
    {
        return "/sbin/bridge fdb " + op + " \"" + mac + "\" dev Bridge vlan " + to_string(vlan) + " permanent";
    }

    static vector<string> mtuCommands()
    {
        vector<string> cmds;
        for (const auto &c : mockCallArgs)
        {
            if (c.find(SET_MTU_CMD) != string::npos)
            {
                cmds.push_back(c);
            }
        }
        return cmds;
    }

    struct VlanMgrMtuTest : public ::testing::Test
    {
        shared_ptr<DBConnector> m_config_db;
        shared_ptr<DBConnector> m_app_db;
        shared_ptr<DBConnector> m_state_db;
        shared_ptr<VlanMgr> m_vlanMgr;
        shared_ptr<Table> m_cfgVlanTable;
        shared_ptr<Table> m_appVlanTable;
        Consumer *m_vlanConsumer;

        virtual void SetUp() override
        {
            testing_db::reset();
            m_config_db = make_shared<DBConnector>("CONFIG_DB", 0);
            m_app_db = make_shared<DBConnector>("APPL_DB", 0);
            m_state_db = make_shared<DBConnector>("STATE_DB", 0);
            m_cfgVlanTable = make_shared<Table>(m_config_db.get(), CFG_VLAN_TABLE_NAME);
            m_appVlanTable = make_shared<Table>(m_app_db.get(), APP_VLAN_TABLE_NAME);

            gMacAddress = MacAddress("00:11:22:33:44:55");
            mockCallArgs.clear();
            mock_set_mtu_rc = 0;
            mock_set_mac_rc = 0;
            mock_link_show_out.clear();
            mock_addr_show_out.clear();
            mock_link_mac = "00:11:22:33:44:55";
            callback = cb;

            createVlanMgr();
        }

        void createVlanMgr()
        {
            /* Same table lists as vlanmgrd.cpp */
            vector<string> cfg_vlan_tables = {
                CFG_VLAN_TABLE_NAME,
                CFG_VLAN_MEMBER_TABLE_NAME,
            };
            vector<string> state_vlan_tables = {
                STATE_OPER_PORT_TABLE_NAME,
                STATE_OPER_FDB_TABLE_NAME,
                STATE_OPER_VLAN_MEMBER_TABLE_NAME
            };
            m_vlanMgr = make_shared<VlanMgr>(m_config_db.get(), m_app_db.get(), m_state_db.get(),
                                             cfg_vlan_tables, state_vlan_tables);
            m_vlanConsumer = dynamic_cast<Consumer *>(m_vlanMgr->getExecutor(CFG_VLAN_TABLE_NAME));
            ASSERT_NE(m_vlanConsumer, nullptr);
            /* Forget the bridge setup commands the constructor ran */
            mockCallArgs.clear();
        }

        virtual void TearDown() override
        {
            callback = nullptr;
            WarmStart::getInstance().m_enabled = false;
        }

        void setVlanKey(const string &key, const vector<FieldValueTuple> &fvs, size_t pending = 0)
        {
            /* Replace the row, so an omitted field (e.g. mtu) is really gone */
            m_cfgVlanTable->del(key);
            m_cfgVlanTable->set(key, fvs);
            deque<KeyOpFieldsValuesTuple> entries;
            entries.push_back({ key, SET_COMMAND, fvs });
            m_vlanConsumer->addToSync(entries);
            m_vlanMgr->doTask();
            EXPECT_EQ(m_vlanConsumer->m_toSync.size(), pending);
        }

        /* A CONFIG_DB VLAN update as the subscriber delivers it: the whole hash */
        void setVlan(const vector<FieldValueTuple> &fvs, size_t pending = 0)
        {
            setVlanKey(VLAN, fvs, pending);
        }

        void delVlan()
        {
            m_cfgVlanTable->del(VLAN);
            deque<KeyOpFieldsValuesTuple> entries;
            entries.push_back({ VLAN, DEL_COMMAND, {} });
            m_vlanConsumer->addToSync(entries);
            m_vlanMgr->doTask();
            EXPECT_EQ(m_vlanConsumer->m_toSync.size(), 0);
        }

        size_t countCommands(const string &needle)
        {
            size_t n = 0;
            for (const auto &c : mockCallArgs)
            {
                if (c.find(needle) != string::npos)
                {
                    n++;
                }
            }
            return n;
        }

        size_t createCommands()
        {
            size_t n = 0;
            for (const auto &c : mockCallArgs)
            {
                if (c.find("type vlan id") != string::npos)
                {
                    n++;
                }
            }
            return n;
        }

        string appMtu()
        {
            string mtu;
            m_appVlanTable->hget(VLAN, "mtu", mtu);
            return mtu;
        }
    };

    /* The VLAN's mtu reaches the kernel Vlan interface when it is created */
    TEST_F(VlanMgrMtuTest, MtuSetOnCreate)
    {
        setVlan({ { "vlanid", "100" }, { "mtu", "1600" } });

        EXPECT_EQ(mtuCommands(), vector<string>({ SET_MTU_CMD + "1600" }));
        EXPECT_EQ(appMtu(), "1600");
    }

    /* A runtime mtu change of an existing VLAN reaches the kernel too (buildimage #174) */
    TEST_F(VlanMgrMtuTest, MtuChangeOnExistingVlan)
    {
        setVlan({ { "vlanid", "100" } });
        EXPECT_EQ(mtuCommands(), vector<string>({ SET_MTU_CMD + "9100" }));
        EXPECT_EQ(appMtu(), "9100");

        for (auto mtu : { "1600", "9000", "9100" })
        {
            mockCallArgs.clear();
            setVlan({ { "vlanid", "100" }, { "mtu", mtu } });
            /* The VLAN is not created again */
            for (const auto &c : mockCallArgs)
            {
                EXPECT_EQ(c.find("type vlan id"), string::npos) << c;
            }
            EXPECT_EQ(mtuCommands(), vector<string>({ SET_MTU_CMD + mtu }));
            EXPECT_EQ(appMtu(), mtu);
        }
    }

    /* Removing the mtu field puts the VLAN back to the default, like APPL_DB */
    TEST_F(VlanMgrMtuTest, MtuRemovedRestoresDefault)
    {
        setVlan({ { "vlanid", "100" }, { "mtu", "1600" } });
        mockCallArgs.clear();
        setVlan({ { "vlanid", "100" } });

        EXPECT_EQ(mtuCommands(), vector<string>({ SET_MTU_CMD + "9100" }));
        EXPECT_EQ(appMtu(), "9100");
    }

    /* The Bridge's mtu is the largest one accepted, also on creation */
    TEST_F(VlanMgrMtuTest, MtuMaximumAccepted)
    {
        setVlan({ { "vlanid", "100" }, { "mtu", "9100" } });

        EXPECT_EQ(mtuCommands(), vector<string>({ SET_MTU_CMD + "9100" }));
        EXPECT_EQ(appMtu(), "9100");
    }

    /* A new over-limit mtu written at runtime is rejected like a malformed
     * one: no host change, nothing published, the working value stays
     * (buildimage #174) */
    TEST_F(VlanMgrMtuTest, MtuAboveBridgeRejectedAtRuntime)
    {
        setVlan({ { "vlanid", "100" }, { "mtu", "1600" } });
        for (auto mtu : { "9101", "9216" })
        {
            mockCallArgs.clear();
            setVlan({ { "vlanid", "100" }, { "mtu", mtu } });
            EXPECT_TRUE(mockCallArgs.empty()) << mtu;
            EXPECT_EQ(appMtu(), "1600") << mtu;
            EXPECT_EQ(m_vlanMgr->m_vlans.count(VLAN), 1);
        }

        /* A new runtime VLAN with an over-limit mtu is not created either */
        mockCallArgs.clear();
        setVlanKey("Vlan101", { { "vlanid", "101" }, { "mtu", "9216" } });
        EXPECT_TRUE(mockCallArgs.empty());
        string value;
        EXPECT_FALSE(m_appVlanTable->hget("Vlan101", "mtu", value));
        EXPECT_EQ(m_vlanMgr->m_vlans.count("Vlan101"), 0);
    }

    /* A saved VLAN with a legacy mtu above the Bridge's is created at 9100 on
     * a cold start instead of being dropped (buildimage #174) */
    TEST_F(VlanMgrMtuTest, LegacyMtuClampedOnColdStart)
    {
        m_cfgVlanTable->set(VLAN, { { "vlanid", "100" }, { "mtu", "9216" } });
        createVlanMgr();

        setVlan({ { "vlanid", "100" }, { "mtu", "9216" } });

        EXPECT_EQ(createCommands(), 1);
        EXPECT_EQ(mtuCommands(), vector<string>({ SET_MTU_CMD + "9100" }));
        EXPECT_EQ(appMtu(), "9100");
        EXPECT_TRUE(m_vlanMgr->m_vlanReplay.empty());

        /* The legacy row is recovered only once; a later runtime write is rejected */
        mockCallArgs.clear();
        setVlan({ { "vlanid", "100" }, { "mtu", "9216" } });
        EXPECT_TRUE(mockCallArgs.empty());
        EXPECT_EQ(appMtu(), "9100");
    }

    /* The same on a warm start: the existing host VLAN is kept, the clamped
     * mtu is published, and the VLAN leaves m_vlanReplay (buildimage #174) */
    TEST_F(VlanMgrMtuTest, LegacyMtuClampedOnWarmStart)
    {
        Table stateVlanTable(m_state_db.get(), STATE_VLAN_TABLE_NAME);
        stateVlanTable.set(VLAN, { { "state", "ok" } });
        m_cfgVlanTable->set(VLAN, { { "vlanid", "100" }, { "mtu", "9216" } });

        WarmStart::initialize("vlanmgrd", "swss");
        WarmStart::getInstance().m_enabled = true;
        createVlanMgr();
        ASSERT_EQ(m_vlanMgr->m_vlanReplay.count(VLAN), 1);

        setVlan({ { "vlanid", "100" }, { "mtu", "9216" } });

        EXPECT_EQ(createCommands(), 0);
        EXPECT_EQ(mtuCommands(), vector<string>({ SET_MTU_CMD + "9100" }));
        EXPECT_EQ(appMtu(), "9100");
        EXPECT_TRUE(m_vlanMgr->m_vlanReplay.empty());
    }

    /* A failed warm legacy clamp stays in m_vlanReplay and keeps the warm
     * no-disruption behavior on the retry, including when a MAC is configured
     * (buildimage #174) */
    TEST_F(VlanMgrMtuTest, LegacyMtuWarmStartRetriedWithoutHostChanges)
    {
        Table stateVlanTable(m_state_db.get(), STATE_VLAN_TABLE_NAME);
        stateVlanTable.set(VLAN, { { "state", "ok" } });
        m_cfgVlanTable->set(VLAN, { { "vlanid", "100" }, { "mtu", "9216" },
                                    { "mac", "00:11:22:33:44:66" } });

        WarmStart::initialize("vlanmgrd", "swss");
        WarmStart::getInstance().m_enabled = true;
        createVlanMgr();
        ASSERT_EQ(m_vlanMgr->m_vlanReplay.count(VLAN), 1);

        WarmStart::WarmStartState state;
        WarmStart::getWarmStartState("vlanmgrd", state);
        EXPECT_NE(state, WarmStart::RECONCILED);

        mock_set_mtu_rc = 1;
        setVlan({ { "vlanid", "100" }, { "mtu", "9216" },
                  { "mac", "00:11:22:33:44:66" } }, 1);
        EXPECT_EQ(createCommands(), 0);
        EXPECT_EQ(mtuCommands(), vector<string>({ SET_MTU_CMD + "9100" }));
        EXPECT_TRUE(appMtu().empty());
        EXPECT_EQ(m_vlanMgr->m_vlanReplay.count(VLAN), 1);
        EXPECT_TRUE(m_vlanMgr->m_legacyMtuReplay.count(VLAN));
        EXPECT_EQ(countCommands("Vlan100 address"), 0);
        EXPECT_EQ(countCommands("/sbin/ip link set Bridge down"), 0);
        WarmStart::getWarmStartState("vlanmgrd", state);
        EXPECT_NE(state, WarmStart::RECONCILED);

        mock_set_mtu_rc = 0;
        mockCallArgs.clear();
        m_vlanMgr->doTask();
        EXPECT_EQ(m_vlanConsumer->m_toSync.size(), 0);
        EXPECT_EQ(mtuCommands(), vector<string>({ SET_MTU_CMD + "9100" }));
        EXPECT_EQ(appMtu(), "9100");
        EXPECT_TRUE(m_vlanMgr->m_vlanReplay.empty());
        EXPECT_FALSE(m_vlanMgr->m_legacyMtuReplay.count(VLAN));
        EXPECT_EQ(countCommands("Vlan100 address"), 0);
        EXPECT_EQ(countCommands("/sbin/ip link set Bridge down"), 0);
        WarmStart::getWarmStartState("vlanmgrd", state);
        EXPECT_EQ(state, WarmStart::RECONCILED);
    }

    /* A failed mtu change is retried on the next pass without a new CONFIG_DB
     * write, and isn't published until it succeeds */
    TEST_F(VlanMgrMtuTest, MtuFailureRetried)
    {
        setVlan({ { "vlanid", "100" }, { "mtu", "1600" } });
        mockCallArgs.clear();

        mock_set_mtu_rc = 1;
        setVlan({ { "vlanid", "100" }, { "mtu", "1500" } }, 1);
        EXPECT_EQ(mtuCommands(), vector<string>({ SET_MTU_CMD + "1500" }));
        EXPECT_EQ(appMtu(), "1600");

        mock_set_mtu_rc = 0;
        mockCallArgs.clear();
        m_vlanMgr->doTask();
        EXPECT_EQ(m_vlanConsumer->m_toSync.size(), 0);
        EXPECT_EQ(mtuCommands(), vector<string>({ SET_MTU_CMD + "1500" }));
        EXPECT_EQ(createCommands(), 0);
        EXPECT_EQ(appMtu(), "1500");
    }

    /* On creation, the VLAN is created once and published only when the mtu is set */
    TEST_F(VlanMgrMtuTest, MtuFailureRetriedOnCreate)
    {
        mock_set_mtu_rc = 1;
        setVlan({ { "vlanid", "100" }, { "mtu", "1600" } }, 1);
        EXPECT_EQ(createCommands(), 1);
        EXPECT_TRUE(appMtu().empty());
        EXPECT_FALSE(m_vlanMgr->isVlanStateOk(VLAN));

        m_vlanMgr->doTask();
        EXPECT_EQ(m_vlanConsumer->m_toSync.size(), 1);
        EXPECT_EQ(createCommands(), 1);

        mock_set_mtu_rc = 0;
        m_vlanMgr->doTask();
        EXPECT_EQ(m_vlanConsumer->m_toSync.size(), 0);
        EXPECT_EQ(createCommands(), 1);
        EXPECT_EQ(appMtu(), "1600");
        EXPECT_TRUE(m_vlanMgr->isVlanStateOk(VLAN));
    }

    /* An mtu retry must not repeat the admin state or MAC changes from the
     * same update; those are applied once, after the mtu succeeds */
    TEST_F(VlanMgrMtuTest, MtuRetryDoesNotRepeatAdminOrMac)
    {
        setVlan({ { "vlanid", "100" }, { "mtu", "1600" },
                  { "mac", "00:11:22:33:44:66" }, { "admin_status", "up" } });
        mockCallArgs.clear();

        mock_set_mtu_rc = 1;
        setVlan({ { "vlanid", "100" }, { "mtu", "1500" },
                  { "mac", "00:11:22:33:44:77" }, { "admin_status", "down" } }, 1);
        EXPECT_EQ(mtuCommands(), vector<string>({ SET_MTU_CMD + "1500" }));
        EXPECT_EQ(countCommands("Vlan100 address"), 0);
        EXPECT_EQ(countCommands("Vlan100 \"down\""), 0);
        EXPECT_EQ(appMtu(), "1600");

        /* A second failed pass still only retries the mtu */
        mockCallArgs.clear();
        m_vlanMgr->doTask();
        EXPECT_EQ(mtuCommands(), vector<string>({ SET_MTU_CMD + "1500" }));
        EXPECT_EQ(countCommands("Vlan100 address"), 0);
        EXPECT_EQ(countCommands("Vlan100 \"down\""), 0);
        EXPECT_EQ(appMtu(), "1600");

        /* Once the mtu succeeds, the other changes are applied exactly once */
        mock_set_mtu_rc = 0;
        mockCallArgs.clear();
        m_vlanMgr->doTask();
        EXPECT_EQ(m_vlanConsumer->m_toSync.size(), 0);
        EXPECT_EQ(mtuCommands(), vector<string>({ SET_MTU_CMD + "1500" }));
        EXPECT_EQ(countCommands("Vlan100 address"), 1);
        EXPECT_EQ(countCommands("Vlan100 \"down\""), 1);
        EXPECT_EQ(appMtu(), "1500");
        string value;
        ASSERT_TRUE(m_appVlanTable->hget(VLAN, "mac", value));
        EXPECT_EQ(value, "00:11:22:33:44:77");
        ASSERT_TRUE(m_appVlanTable->hget(VLAN, "admin_status", value));
        EXPECT_EQ(value, "down");
    }

    TEST_F(VlanMgrMtuTest, MtuOnlyUpdateAndRevertPreserveConfiguredSviMac)
    {
        const string baseMac = "02:00:00:00:00:10";
        const string overrideMac = "02:00:00:00:00:11";
        Table cfgVlanIntfTable(m_config_db.get(), CFG_VLAN_INTF_TABLE_NAME);
        cfgVlanIntfTable.set(VLAN, {{"mac_addr", overrideMac}});
        setVlan({{"vlanid", "100"}, {"mac", baseMac}});
        mockCallArgs.clear();

        setVlan({{"vlanid", "100"}, {"mac", baseMac}, {"mtu", "9000"}});
        EXPECT_EQ(appMtu(), "9000");
        setVlan({{"vlanid", "100"}, {"mac", baseMac}});
        EXPECT_EQ(appMtu(), "9100");
        EXPECT_EQ(mtuCommands(), vector<string>({SET_MTU_CMD + "9000", SET_MTU_CMD + "9100"}));
        EXPECT_EQ(countCommands("Vlan100 address"), 0);
        EXPECT_EQ(countCommands("Bridge down"), 0);
        string value;
        ASSERT_TRUE(m_appVlanTable->hget(VLAN, "mac", value));
        EXPECT_EQ(value, baseMac);

        const string newBaseMac = "02:00:00:00:00:12";
        mockCallArgs.clear();
        setVlan({{"vlanid", "100"}, {"mac", newBaseMac}});
        EXPECT_EQ(countCommands("Bridge address"), 0);
        EXPECT_EQ(countCommands("Vlan100 address"), 0);
        EXPECT_EQ(countCommands("Bridge down"), 0);
        ASSERT_TRUE(m_appVlanTable->hget(VLAN, "mac", value));
        EXPECT_EQ(value, newBaseMac);
    }

    TEST_F(VlanMgrMtuTest, RemovingBaseUnderOverrideAllowsReaddingSameMac)
    {
        const string baseMac = "02:00:00:00:00:10";
        const string systemMac = gMacAddress.to_string();
        Table cfgVlanIntfTable(m_config_db.get(), CFG_VLAN_INTF_TABLE_NAME);
        cfgVlanIntfTable.set(VLAN, {{"mac_addr", "02:00:00:00:00:11"},
                                   {"ipv6_use_link_local_only", "enable"}});
        setVlan({{"vlanid", "100"}, {"mac", baseMac}});

        mockCallArgs.clear();
        setVlan({{"vlanid", "100"}});
        string appliedMac;
        ASSERT_TRUE(m_appVlanTable->hget(VLAN, "mac", appliedMac));
        EXPECT_EQ(appliedMac, systemMac);
        EXPECT_EQ(countCommands("Bridge address"), 0);
        EXPECT_EQ(countCommands("Bridge down"), 0);
        EXPECT_EQ(countCommands("Vlan100 address"), 0);

        mockCallArgs.clear();
        setVlan({{"vlanid", "100"}, {"mtu", "9000"}});
        EXPECT_EQ(countCommands("Bridge down"), 0);
        EXPECT_EQ(countCommands("Vlan100 address"), 0);

        cfgVlanIntfTable.hdel(VLAN, "mac_addr");
        mockCallArgs.clear();
        setVlan({{"vlanid", "100"}, {"mac", baseMac}});
        ASSERT_TRUE(m_appVlanTable->hget(VLAN, "mac", appliedMac));
        EXPECT_EQ(appliedMac, baseMac);
        EXPECT_EQ(countCommands("link set Bridge"), 0);
        EXPECT_EQ(countCommands("Vlan100 address \"" + baseMac + "\""), 1);
    }

    /* A base MAC change on a VLAN without an override must not disturb another
     * VLAN's overridden SVI: only the changed VLAN interface is cycled and the
     * shared Bridge is not touched (buildimage #332) */
    TEST_F(VlanMgrMtuTest, BaseMacChangeCyclesOnlyItsOwnVlan)
    {
        const string firstMac = "02:00:00:00:00:10";
        const string secondMac = "02:00:00:00:00:12";
        const string set = "/sbin/ip link set Vlan100 ";
        Table cfgVlanIntfTable(m_config_db.get(), CFG_VLAN_INTF_TABLE_NAME);
        cfgVlanIntfTable.set("Vlan200", {{"mac_addr", "02:00:00:00:00:11"}});
        setVlanKey("Vlan200", {{"vlanid", "200"}, {"mac", "02:00:00:00:00:20"}});
        setVlan({{"vlanid", "100"}});

        /* Add, change and remove the VLAN.mac of the VLAN without an override.
         * The bridge's local entry for the MAC moves along with it. */
        const vector<pair<vector<FieldValueTuple>, vector<string>>> updates{
            {{{"vlanid", "100"}, {"mac", firstMac}},
             {set + "address \"" + firstMac + "\"", fdbCmd("replace", firstMac)}},
            {{{"vlanid", "100"}, {"mac", secondMac}},
             {set + "address \"" + secondMac + "\"", fdbCmd("replace", secondMac), fdbCmd("del", firstMac)}},
            /* Back on the system MAC, which has its entry already */
            {{{"vlanid", "100"}},
             {set + "address \"" + gMacAddress.to_string() + "\"", fdbCmd("del", secondMac)}},
        };
        for (const auto &update : updates)
        {
            mockCallArgs.clear();
            setVlan(update.first);
            vector<string> expected{SET_MTU_CMD + "9100", LINK_SHOW_CMD, ADDR_SHOW_CMD, set + "down"};
            expected.insert(expected.end(), update.second.begin(), update.second.end());
            expected.push_back(set + "up");
            EXPECT_EQ(mockCallArgs, expected);
        }

        /* An admin down VLAN interface stays down */
        mockCallArgs.clear();
        setVlan({{"vlanid", "100"}, {"mac", firstMac}, {"admin_status", "down"}});
        EXPECT_EQ(countCommands(set + "address \"" + firstMac + "\""), 1);
        EXPECT_EQ(countCommands(set + "up"), 0);
        EXPECT_EQ(countCommands(ADDR_SHOW_CMD), 0);
        EXPECT_EQ(countCommands("-6 address add"), 0);
        EXPECT_EQ(countCommands(fdbCmd("replace", firstMac)), 1);
        EXPECT_EQ(countCommands("link set Bridge"), 0);
        EXPECT_EQ(countCommands("Vlan200"), 0);
        EXPECT_EQ(countCommands("vlan 200"), 0);
    }

    /* A MAC other than the system's needs the bridge's local entry for its VLAN
     * (buildimage #332): without it the kernel floods frames for the SVI out of
     * the member ports. Set, change, remove and delete are all covered. */
    TEST_F(VlanMgrMtuTest, BaseMacHasLocalBridgeEntryUntilRemoved)
    {
        const string firstMac = "02:00:00:00:00:10";
        const string secondMac = "02:00:00:00:00:12";
        const string set = "/sbin/ip link set Vlan100 ";

        /* Created with a custom MAC: an entry for it only, none for the system MAC */
        mockCallArgs.clear();
        setVlan({{"vlanid", "100"}, {"mac", firstMac}});
        EXPECT_EQ(countCommands("fdb"), 1);
        EXPECT_EQ(countCommands(fdbCmd("replace", firstMac)), 1);

        /* Upper case input is entered the way the kernel prints it */
        mockCallArgs.clear();
        setVlan({{"vlanid", "100"}, {"mac", "02:00:00:00:00:1A"}});
        EXPECT_EQ(countCommands("fdb"), 2);
        EXPECT_EQ(countCommands(fdbCmd("replace", "02:00:00:00:00:1a")), 1);
        EXPECT_EQ(countCommands(fdbCmd("del", firstMac)), 1);

        mockCallArgs.clear();
        setVlan({{"vlanid", "100"}, {"mac", secondMac}});
        EXPECT_EQ(countCommands(fdbCmd("replace", secondMac)), 1);
        EXPECT_EQ(countCommands(fdbCmd("del", "02:00:00:00:00:1a")), 1);

        /* Updates that leave the MAC alone leave the entry alone */
        mockCallArgs.clear();
        setVlan({{"vlanid", "100"}, {"mac", secondMac}, {"mtu", "9000"}});
        EXPECT_EQ(countCommands("fdb"), 0);

        /* A rejected MAC changes nothing in the bridge */
        mock_set_mac_rc = 1;
        mockCallArgs.clear();
        setVlan({{"vlanid", "100"}, {"mac", firstMac}}, 1);
        EXPECT_EQ(countCommands("fdb"), 0);
        mock_set_mac_rc = 0;
        m_vlanMgr->doTask();
        EXPECT_EQ(countCommands(fdbCmd("replace", firstMac)), 1);
        EXPECT_EQ(countCommands(fdbCmd("del", secondMac)), 1);

        /* Deleting the VLAN takes the entry out while the VID is still on the
         * Bridge; the kernel refuses the delete afterwards */
        mockCallArgs.clear();
        delVlan();
        ASSERT_EQ(mockCallArgs.size(), 3u);
        EXPECT_EQ(mockCallArgs[0], LINK_SHOW_CMD);
        EXPECT_EQ(mockCallArgs[1], fdbCmd("del", firstMac));
        EXPECT_NE(mockCallArgs[2].find("vlan del vid 100 dev Bridge self"), string::npos);

        /* A VLAN on the system MAC has nothing to remove */
        mock_link_mac = gMacAddress.to_string();
        mockCallArgs.clear();
        setVlan({{"vlanid", "100"}});
        EXPECT_EQ(countCommands("fdb"), 0);
        mockCallArgs.clear();
        delVlan();
        EXPECT_EQ(countCommands("fdb"), 0);
    }

    /* The MAC on the interface at delete time decides which entry goes, so an
     * override that intfmgrd put there is cleaned up too */
    TEST_F(VlanMgrMtuTest, DeleteRemovesEntryOfTheMacOnTheInterface)
    {
        const string overrideMac = "02:00:00:00:00:11";
        setVlan({{"vlanid", "100"}, {"mac", "02:00:00:00:00:10"}});
        mock_link_mac = overrideMac;
        mockCallArgs.clear();
        delVlan();
        EXPECT_EQ(countCommands(fdbCmd("del", overrideMac)), 1);
        EXPECT_EQ(countCommands("fdb"), 1);
    }

    /* Going down drops the configured link-local addresses, and only vlanmgrd
     * sees this cycle, so it puts them back after the interface is up */
    TEST_F(VlanMgrMtuTest, ConfiguredLinkLocalRestoredAfterBaseMacChange)
    {
        const string oldMac = "00:11:22:33:44:55";
        const string mac = "02:00:00:00:00:10";
        const string set = "/sbin/ip link set Vlan100 ";
        setVlan({{"vlanid", "100"}});

        /* A configured address, the kernel's own for the old MAC, and a
         * global one that a link scope query does not return */
        mock_link_show_out = "7: Vlan100@Bridge: <BROADCAST,MULTICAST,UP> mtu 9100 qdisc noqueue state UP mode DEFAULT group default qlen 1000\\"
                             "    link/ether " + oldMac + " brd ff:ff:ff:ff:ff:ff\n";
        mock_addr_show_out = "7: Vlan100    inet6 fe80::1/64 scope link \\       valid_lft forever preferred_lft forever\n"
                             "7: Vlan100    inet6 fe80::211:22ff:fe33:4455/64 scope link \\       valid_lft forever preferred_lft forever\n"
                             "7: Vlan100    inet6 fe80::2/64 scope link tentative \\       valid_lft forever preferred_lft forever\n";
        mockCallArgs.clear();
        setVlan({{"vlanid", "100"}, {"mac", mac}});
        EXPECT_EQ(mockCallArgs, vector<string>({
            SET_MTU_CMD + "9100",
            LINK_SHOW_CMD,
            ADDR_SHOW_CMD,
            set + "down",
            set + "address \"" + mac + "\"",
            fdbCmd("replace", mac),
            set + "up",
            "/sbin/ip -6 address add \"fe80::1/64\" dev \"Vlan100\"",
        }));

        /* Nothing is added back to a VLAN that is configured down */
        mockCallArgs.clear();
        setVlan({{"vlanid", "100"}, {"mac", oldMac}, {"admin_status", "down"}});
        EXPECT_EQ(countCommands("-6 address add"), 0);
        EXPECT_EQ(countCommands(set + "up"), 0);

        /* A rejected MAC restores them too */
        mock_set_mac_rc = 1;
        mockCallArgs.clear();
        setVlan({{"vlanid", "100"}, {"mac", mac}}, 1);
        EXPECT_EQ(countCommands(set + "up"), 1);
        EXPECT_EQ(countCommands("/sbin/ip -6 address add \"fe80::1/64\" dev \"Vlan100\""), 1);
    }

    /* A rejected MAC must not leave the VLAN interface down */
    TEST_F(VlanMgrMtuTest, BaseMacFailureBringsVlanBackUp)
    {
        const string mac = "02:00:00:00:00:10";
        const string set = "/sbin/ip link set Vlan100 ";
        const vector<FieldValueTuple> withMac{{"vlanid", "100"}, {"mac", mac}};
        setVlan({{"vlanid", "100"}});

        mockCallArgs.clear();
        mock_set_mac_rc = 1;
        /* Orch::doTask() logs the failure and keeps the update pending */
        setVlan(withMac, 1);
        /* The rejected write leaves the bridge alone */
        const vector<string> failed{
            SET_MTU_CMD + "9100",
            LINK_SHOW_CMD,
            ADDR_SHOW_CMD,
            set + "down",
            set + "address \"" + mac + "\"",
            set + "up",
        };
        EXPECT_EQ(mockCallArgs, failed);

        /* The retry applies the MAC once the kernel accepts it */
        mock_set_mac_rc = 0;
        mockCallArgs.clear();
        m_vlanMgr->doTask();
        EXPECT_EQ(m_vlanConsumer->m_toSync.size(), 0);
        EXPECT_EQ(mockCallArgs, vector<string>({
            SET_MTU_CMD + "9100",
            LINK_SHOW_CMD,
            ADDR_SHOW_CMD,
            set + "down",
            set + "address \"" + mac + "\"",
            fdbCmd("replace", mac),
            set + "up",
        }));
        string appliedMac;
        ASSERT_TRUE(m_appVlanTable->hget(VLAN, "mac", appliedMac));
        EXPECT_EQ(appliedMac, mac);
    }

    TEST_F(VlanMgrMtuTest, WarmReplayKeepsHostMacOnNextMtuUpdate)
    {
        const string baseMac = "02:00:00:00:00:10";
        const vector<FieldValueTuple> saved{{"vlanid", "100"}, {"mac", baseMac}, {"mtu", "9100"}};
        Table stateVlanTable(m_state_db.get(), STATE_VLAN_TABLE_NAME);
        stateVlanTable.set(VLAN, {{"state", "ok"}});
        m_cfgVlanTable->set(VLAN, saved);
        m_appVlanTable->set(VLAN, {{"mac", baseMac}, {"mtu", "9100"}});
        Table cfgVlanIntfTable(m_config_db.get(), CFG_VLAN_INTF_TABLE_NAME);
        cfgVlanIntfTable.set(VLAN, {{"mac_addr", "02:00:00:00:00:11"}});

        WarmStart::initialize("vlanmgrd", "swss");
        WarmStart::getInstance().m_enabled = true;
        createVlanMgr();
        ASSERT_EQ(m_vlanMgr->m_vlanReplay.count(VLAN), 1);
        setVlan(saved);
        EXPECT_TRUE(m_vlanMgr->m_vlanReplay.empty());
        EXPECT_TRUE(mockCallArgs.empty());

        setVlan({{"vlanid", "100"}, {"mac", baseMac}, {"mtu", "9000"}});
        EXPECT_EQ(appMtu(), "9000");
        setVlan(saved);
        EXPECT_EQ(appMtu(), "9100");
        EXPECT_EQ(mtuCommands(), vector<string>({SET_MTU_CMD + "9000", SET_MTU_CMD + "9100"}));
        EXPECT_EQ(countCommands("Vlan100 address"), 0);
        EXPECT_EQ(countCommands("Bridge down"), 0);
    }

    TEST_F(VlanMgrMtuTest, WarmReplayPublishesChangedBaseUnderSviOverride)
    {
        const string latestBase = "02:00:00:00:00:12";
        const vector<FieldValueTuple> saved{{"vlanid", "100"}, {"mac", latestBase}, {"mtu", "9100"}};
        Table stateVlanTable(m_state_db.get(), STATE_VLAN_TABLE_NAME);
        stateVlanTable.set(VLAN, {{"state", "ok"}});
        m_cfgVlanTable->set(VLAN, saved);
        m_appVlanTable->set(VLAN, {{"mac", "02:00:00:00:00:10"}, {"mtu", "9100"}});
        Table cfgVlanIntfTable(m_config_db.get(), CFG_VLAN_INTF_TABLE_NAME);
        cfgVlanIntfTable.set(VLAN, {{"mac_addr", "02:00:00:00:00:11"}});

        WarmStart::initialize("vlanmgrd", "swss");
        WarmStart::getInstance().m_enabled = true;
        createVlanMgr();
        ASSERT_EQ(m_vlanMgr->m_vlanReplay.count(VLAN), 1);
        setVlan(saved);
        EXPECT_TRUE(m_vlanMgr->m_vlanReplay.empty());
        string appliedMac;
        ASSERT_TRUE(m_appVlanTable->hget(VLAN, "mac", appliedMac));
        EXPECT_EQ(appliedMac, latestBase);
        EXPECT_EQ(countCommands("Bridge address"), 0);
        EXPECT_EQ(countCommands("Bridge down"), 0);
        EXPECT_EQ(countCommands("Vlan100 address"), 0);
    }

    /* Removing mtu from the desired row supersedes a pending retry of the old
     * value, even though the Consumer merged the old SET into the new one */
    TEST_F(VlanMgrMtuTest, MtuRemovalSupersedesPendingRetry)
    {
        setVlan({ { "vlanid", "100" }, { "mtu", "1600" } });
        mockCallArgs.clear();

        mock_set_mtu_rc = 1;
        setVlan({ { "vlanid", "100" }, { "mtu", "1500" } }, 1);
        EXPECT_EQ(mtuCommands(), vector<string>({ SET_MTU_CMD + "1500" }));
        EXPECT_EQ(appMtu(), "1600");

        /* The operator removes mtu while the 1500 change is still retrying */
        mockCallArgs.clear();
        setVlan({ { "vlanid", "100" } }, 1);
        EXPECT_EQ(mtuCommands(), vector<string>({ SET_MTU_CMD + "9100" }));
        EXPECT_EQ(appMtu(), "1600");

        mock_set_mtu_rc = 0;
        mockCallArgs.clear();
        m_vlanMgr->doTask();
        EXPECT_EQ(m_vlanConsumer->m_toSync.size(), 0);
        EXPECT_EQ(mtuCommands(), vector<string>({ SET_MTU_CMD + "9100" }));
        EXPECT_EQ(countCommands(SET_MTU_CMD + "1500"), 0);
        EXPECT_EQ(appMtu(), "9100");
    }

    /* Deleting the VLAN cancels a pending mtu retry */
    TEST_F(VlanMgrMtuTest, DeleteCancelsMtuRetry)
    {
        mock_set_mtu_rc = 1;
        setVlan({ { "vlanid", "100" }, { "mtu", "1600" } }, 1);

        mockCallArgs.clear();
        delVlan();
        EXPECT_TRUE(mtuCommands().empty());
        EXPECT_EQ(m_vlanMgr->m_vlans.count(VLAN), 0);
        EXPECT_TRUE(appMtu().empty());

        m_vlanMgr->doTask();
        EXPECT_TRUE(mtuCommands().empty());
    }

    /* A malformed mtu never reaches the shell */
    TEST_F(VlanMgrMtuTest, InvalidMtuNotApplied)
    {
        for (auto mtu : { "abc", "1600; reboot", "-1", "0", "99999999999", "+1600", " 1600", "" })
        {
            mockCallArgs.clear();
            setVlan({ { "vlanid", "100" }, { "mtu", mtu } });
            EXPECT_TRUE(mtuCommands().empty()) << mtu;
            EXPECT_TRUE(mockCallArgs.empty()) << mtu;
            EXPECT_TRUE(appMtu().empty()) << mtu;
            EXPECT_EQ(m_vlanMgr->m_vlans.count(VLAN), 0);
        }
    }
    TEST_F(VlanMgrMtuTest, InvalidMtuPreservesAcceptedState)
    {
        setVlan({ { "vlanid", "100" }, { "mtu", "1600" } });
        mockCallArgs.clear();
        setVlan({ { "vlanid", "100" }, { "mtu", "invalid" } });
        EXPECT_TRUE(mockCallArgs.empty());
        EXPECT_EQ(appMtu(), "1600");
        EXPECT_EQ(m_vlanMgr->m_vlans.count(VLAN), 1);
    }

}
