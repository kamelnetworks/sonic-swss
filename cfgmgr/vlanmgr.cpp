#include <string.h>
#include <arpa/inet.h>
#include <sstream>
#include <algorithm>
#include <cstdint>
#include "logger.h"
#include "producerstatetable.h"
#include "macaddress.h"
#include "vlanmgr.h"
#include "exec.h"
#include "tokenize.h"
#include "shellcmd.h"
#include "warm_restart.h"
#include <swss/redisutility.h>

using namespace std;
using namespace swss;

#define VLAN_PREFIX         "Vlan"
#define LAG_PREFIX          "PortChannel"
#define DEFAULT_VLAN_ID     "1"
/* The Bridge's mtu, which is also the largest mtu the kernel accepts for a host VLAN */
#define BRIDGE_MTU          9100
#define DEFAULT_MTU_STR     std::to_string(BRIDGE_MTU)
#define VLAN_HLEN            4

extern MacAddress gMacAddress;

namespace
{
/*
 * Link-local prefixes in the output of "ip -6 -o address show dev X scope
 * link", without the one the kernel generated from the MAC "mac" (its
 * "link/ether" text from "ip -o link show"). That one is regenerated on up;
 * what is left was added on purpose and does not survive an admin down.
 */
std::vector<std::string> configuredLinkLocals(const std::string &link, const std::string &addrs)
{
    std::vector<std::string> prefixes;
    unsigned int mac[6] = {};
    bool has_mac = false;
    auto pos = link.find(" link/ether ");
    if (pos != std::string::npos)
    {
        has_mac = sscanf(link.c_str() + pos + strlen(" link/ether "), "%2x:%2x:%2x:%2x:%2x:%2x",
                         &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]) == 6;
    }

    std::istringstream lines(addrs);
    std::string line;
    while (std::getline(lines, line))
    {
        if (line.find("tentative") != std::string::npos || line.find("dadfailed") != std::string::npos)
        {
            continue;
        }
        std::istringstream tokens(line);
        std::string token, prefix;
        while (tokens >> token)
        {
            if (token == "inet6" && (tokens >> prefix))
            {
                break;
            }
            prefix.clear();
        }
        auto slash = prefix.find('/');
        if (slash == std::string::npos || slash + 1 == prefix.size() ||
            prefix.find_first_not_of("0123456789", slash + 1) != std::string::npos)
        {
            continue;
        }
        struct in6_addr addr;
        if (inet_pton(AF_INET6, prefix.substr(0, slash).c_str(), &addr) != 1 ||
            addr.s6_addr[0] != 0xfe || (addr.s6_addr[1] & 0xc0) != 0x80)
        {
            continue;
        }
        if (has_mac)
        {
            const uint8_t id[8] = {static_cast<uint8_t>(mac[0] ^ 0x02), static_cast<uint8_t>(mac[1]),
                                   static_cast<uint8_t>(mac[2]), 0xff, 0xfe, static_cast<uint8_t>(mac[3]),
                                   static_cast<uint8_t>(mac[4]), static_cast<uint8_t>(mac[5])};
            if (memcmp(addr.s6_addr + 8, id, sizeof(id)) == 0)
            {
                continue;
            }
        }
        prefixes.push_back(prefix);
    }
    return prefixes;
}

/* The MAC in the output of "ip -o link show dev X", in lower case, or empty. */
std::string linkMac(const std::string &link)
{
    const std::string tag = " link/ether ";
    auto pos = link.find(tag);
    if (pos == std::string::npos)
    {
        return "";
    }
    std::string mac = link.substr(pos + tag.size(), 17);
    std::transform(mac.begin(), mac.end(), mac.begin(), ::tolower);
    if (mac.size() != 17)
    {
        return "";
    }
    for (size_t i = 0; i < mac.size(); i++)
    {
        const bool colon = (i % 3) == 2;
        if (colon ? mac[i] != ':' : !isxdigit(static_cast<unsigned char>(mac[i])))
        {
            return "";
        }
    }
    return mac;
}

bool parseMtu(const std::string &mtu, uint32_t &mtu_value)
{
    try
    {
        size_t pos = 0;
        unsigned long v = stoul(mtu, &pos);
        if (mtu.empty() || mtu.find_first_not_of("0123456789") != string::npos ||
            pos != mtu.size() || v == 0 || v > UINT32_MAX)
        {
            return false;
        }
        mtu_value = static_cast<uint32_t>(v);
        return true;
    }
    catch (...)
    {
        return false;
    }
}
}

VlanMgr::VlanMgr(DBConnector *cfgDb, DBConnector *appDb, DBConnector *stateDb, const vector<string> &tableNames,
        const vector<string> &stateTableNames) :
        Orch(cfgDb, stateDb, tableNames, stateTableNames),
        m_appVlanTableProducer(appDb, APP_VLAN_TABLE_NAME),
        m_appVlanMemberTableProducer(appDb, APP_VLAN_MEMBER_TABLE_NAME),
        m_appFdbTableProducer(appDb, APP_FDB_TABLE_NAME),
        m_appPortTableProducer(appDb, APP_PORT_TABLE_NAME),
        m_cfgVlanTable(cfgDb, CFG_VLAN_TABLE_NAME),
        m_cfgVlanMemberTable(cfgDb, CFG_VLAN_MEMBER_TABLE_NAME),
        m_cfgLagMemberTable(cfgDb, CFG_LAG_MEMBER_TABLE_NAME),
        m_cfgVlanIntfTable(cfgDb, CFG_VLAN_INTF_TABLE_NAME),
        m_appVlanTable(appDb, APP_VLAN_TABLE_NAME),
        m_statePortTable(stateDb, STATE_PORT_TABLE_NAME),
        m_stateLagTable(stateDb, STATE_LAG_TABLE_NAME),
        m_stateVlanTable(stateDb, STATE_VLAN_TABLE_NAME),
        m_stateVlanMemberTable(stateDb, STATE_VLAN_MEMBER_TABLE_NAME),
        replayDone(false)
{
    SWSS_LOG_ENTER();

    /*
     * Remember the VLANs whose saved CONFIG_DB row has an mtu that only an
     * older image would have accepted. They are recovered once, when the
     * daemon starts or replays, and are rejected like any other over-limit
     * write from then on.
     */
    vector<string> vlanKeys;
    m_cfgVlanTable.getKeys(vlanKeys);
    for (const auto &k : vlanKeys)
    {
        vector<FieldValueTuple> fvs;
        if (!m_cfgVlanTable.get(k, fvs))
        {
            continue;
        }
        auto mtu = fvsGetValue(fvs, "mtu", true);
        uint32_t mtu_value = 0;
        if (mtu && parseMtu(*mtu, mtu_value) && mtu_value > BRIDGE_MTU)
        {
            m_legacyMtuReplay.insert(k);
        }
    }

    if (WarmStart::isWarmStart())
    {
        vector<string> vlanMemberKeys;

        /* cache all vlan and vlan member config */
        m_cfgVlanMemberTable.getKeys(vlanMemberKeys);
        for (auto k : vlanKeys)
        {
            m_vlanReplay.insert(k);
        }
        for (auto k : vlanMemberKeys)
        {
            m_vlanMemberReplay.insert(k);
        }
        if (m_vlanReplay.empty())
        {
            replayDone = true;
            WarmStart::setWarmStartState("vlanmgrd", WarmStart::REPLAYED);
            SWSS_LOG_NOTICE("vlanmgr warmstart state set to REPLAYED");
            WarmStart::setWarmStartState("vlanmgrd", WarmStart::RECONCILED);
            SWSS_LOG_NOTICE("vlanmgr warmstart state set to RECONCILED");
        }
        const std::string cmds = std::string("")
          + IP_CMD + " link show " + DOT1Q_BRIDGE_NAME + " 2>/dev/null";

        std::string res;
        int ret = swss::exec(cmds, res);
        if (ret == 0)
        {
            // Don't reset vlan aware bridge upon swss docker warm restart.
            SWSS_LOG_INFO("vlanmgrd warm start, skipping bridge create");
            return;
        }
    }
    // Initialize Linux dot1q bridge and enable vlan filtering
    // The command should be generated as:
    // /bin/bash -c "/sbin/ip link del Bridge 2>/dev/null ;
    //               /sbin/ip link add Bridge up type bridge &&
    //               /sbin/ip link set Bridge mtu {{ mtu_size }} &&
    //               /sbin/ip link set Bridge address {{gMacAddress}} &&
    //               /sbin/bridge vlan del vid 1 dev Bridge self;
    //               /sbin/ip link del dummy 2>/dev/null;
    //               /sbin/ip link add dummy type dummy &&
    //               /sbin/ip link set dummy master Bridge &&
    //               /sbin/ip link set dummy up;
    //               /sbin/ip link set Bridge down &&
    //               /sbin/ip link set Bridge up"
    // Note: We shutdown and start-up the Bridge at the end to ensure that its
    //       link-local IPv6 address matches its MAC address.

    const std::string cmds = std::string("")
      + BASH_CMD + " -c \""
      + IP_CMD + " link del " + DOT1Q_BRIDGE_NAME + " 2>/dev/null; "
      + IP_CMD + " link add " + DOT1Q_BRIDGE_NAME + " up type bridge && "
      + IP_CMD + " link set " + DOT1Q_BRIDGE_NAME + " mtu " + DEFAULT_MTU_STR + " && "
      + IP_CMD + " link set " + DOT1Q_BRIDGE_NAME + " address " + gMacAddress.to_string() + " && "
      + BRIDGE_CMD + " vlan del vid " + DEFAULT_VLAN_ID + " dev " + DOT1Q_BRIDGE_NAME + " self; "
      + IP_CMD + " link del dev dummy 2>/dev/null; "
      + IP_CMD + " link add dummy type dummy && "
      + IP_CMD + " link set dummy master " + DOT1Q_BRIDGE_NAME + " && "
      + IP_CMD + " link set dummy up; "
      + IP_CMD + " link set " + DOT1Q_BRIDGE_NAME + " down && "
      + IP_CMD + " link set " + DOT1Q_BRIDGE_NAME + " up\"";

    std::string res;
    EXEC_WITH_ERROR_THROW(cmds, res);

    // /sbin/ip link set Bridge type bridge vlan_filtering 1
    const std::string vlan_filtering_cmd = std::string(IP_CMD) + " link set " + DOT1Q_BRIDGE_NAME + " type bridge vlan_filtering 1";
    EXEC_WITH_ERROR_THROW(vlan_filtering_cmd, res);

    // /sbin/ip link set Bridge type bridge no_linklocal_learn 1
    const std::string no_ll_learn_cmd = std::string(IP_CMD) + " link set " + DOT1Q_BRIDGE_NAME + " type bridge no_linklocal_learn 1";
    EXEC_WITH_ERROR_THROW(no_ll_learn_cmd, res);
}

bool VlanMgr::addHostVlan(int vlan_id)
{
    SWSS_LOG_ENTER();

    // The command should be generated as:
    // /bin/bash -c "/sbin/bridge vlan add vid {{vlan_id}} dev Bridge self &&
    //               /sbin/ip link add link Bridge up name Vlan{{vlan_id}} address {{gMacAddress}} type vlan id {{vlan_id}}"
    const std::string cmds = std::string("")
      + BASH_CMD + " -c \""
      + BRIDGE_CMD + " vlan add vid " + std::to_string(vlan_id) + " dev " + DOT1Q_BRIDGE_NAME + " self && "
      + IP_CMD + " link add link " + DOT1Q_BRIDGE_NAME
               + " up"
               + " name " + VLAN_PREFIX + std::to_string(vlan_id)
               + " address " + gMacAddress.to_string()
               + " type vlan id " + std::to_string(vlan_id) + "\"";

    std::string res;
    EXEC_WITH_ERROR_THROW(cmds, res);

    res.clear();
    const std::string echo_cmd = std::string("")
      + ECHO_CMD + " 0 > /proc/sys/net/ipv4/conf/" + VLAN_PREFIX + std::to_string(vlan_id) + "/arp_evict_nocarrier";
    swss::exec(echo_cmd, res);

    return true;
}

bool VlanMgr::removeHostVlan(int vlan_id)
{
    SWSS_LOG_ENTER();

    // The command should be generated as:
    // /bin/bash -c "/sbin/ip link del Vlan{{vlan_id}} &&
    //               /sbin/bridge vlan del vid {{vlan_id}} dev Bridge self"
    const std::string cmds = std::string("")
      + BASH_CMD + " -c \""
      + IP_CMD + " link del " + VLAN_PREFIX + std::to_string(vlan_id) + " && "
      + BRIDGE_CMD + " vlan del vid " + std::to_string(vlan_id) + " dev " + DOT1Q_BRIDGE_NAME + " self\"";

    // A MAC of this VLAN that differs from the Bridge's has a local entry in
    // the bridge, which the kernel does not drop with the VLAN. Take it out
    // first: once the VID has left the Bridge the delete is refused (EINVAL)
    // and the entry stays until a reboot.
    std::string link, res;
    swss::exec(std::string(IP_CMD) + " -o link show dev " + shellquote(VLAN_PREFIX + std::to_string(vlan_id)), link);
    const std::string mac = linkMac(link);
    setHostVlanFdb(vlan_id, "del", mac);

    res.clear();
    EXEC_WITH_ERROR_THROW(cmds, res);

    return true;
}

/*
 * The Bridge's own MAC has a local entry per VLAN, which makes the bridge
 * deliver frames for it to the host instead of flooding them. A VLAN interface
 * with another MAC needs the same entry, or the bridge treats its MAC as an
 * unknown unicast address and copies every frame to the other member ports in
 * software. The system MAC already has its entry and is skipped.
 */
void VlanMgr::setHostVlanFdb(int vlan_id, const string &op, const string &mac)
{
    SWSS_LOG_ENTER();

    string lower = mac;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
    if (lower.empty() || lower == gMacAddress.to_string())
    {
        return;
    }

    // /sbin/bridge fdb {{replace|del}} {{mac}} dev Bridge vlan {{vlan_id}} permanent
    const std::string cmd = std::string(BRIDGE_CMD) + " fdb " + op + " " + shellquote(lower) + " dev " +
                            DOT1Q_BRIDGE_NAME + " vlan " + std::to_string(vlan_id) + " permanent";
    std::string res;
    int ret = swss::exec(cmd, res);
    if (ret != 0)
    {
        SWSS_LOG_ERROR("Command '%s' failed with rc %d: %s", cmd.c_str(), ret, res.c_str());
    }
}

bool VlanMgr::setHostVlanAdminState(int vlan_id, const string &admin_status)
{
    SWSS_LOG_ENTER();

    // The command should be generated as:
    // /sbin/ip link set Vlan{{vlan_id}} {{admin_status}}
    ostringstream cmds;
    cmds << IP_CMD " link set " VLAN_PREFIX + std::to_string(vlan_id) + " " << shellquote(admin_status);

    std::string res;
    EXEC_WITH_ERROR_THROW(cmds.str(), res);

    return true;
}

bool VlanMgr::setHostVlanMtu(int vlan_id, uint32_t mtu)
{
    SWSS_LOG_ENTER();

    // The command should be generated as:
    // /sbin/ip link set Vlan{{vlan_id}} mtu {{mtu}}
    const std::string cmds = std::string("")
      + IP_CMD + " link set " + VLAN_PREFIX + std::to_string(vlan_id) + " mtu " + std::to_string(mtu);

    std::string res;
    int ret = swss::exec(cmds, res);
    if (ret == 0)
    {
        return true;
    }

    SWSS_LOG_ERROR("Failed to set %s%d mtu %u, cmd: %s, rc: %d, error: %s",
                   VLAN_PREFIX, vlan_id, mtu, cmds.c_str(), ret, res.c_str());
    return false;
}

bool VlanMgr::setHostVlanMac(int vlan_id, const string &mac, bool admin_up)
{
    SWSS_LOG_ENTER();

    std::string res;
    const std::string dev = VLAN_PREFIX + std::to_string(vlan_id);
    const std::string link_set = std::string(IP_CMD) + " link set " + dev;

    /*
     * Going down removes every IPv6 link-local address of the interface, the
     * configured ones included, and nothing else puts them back. Note them
     * first and add them again after the interface is up. Skip this for a VLAN
     * that stays down: its addresses are gone already and come back with it.
     */
    std::vector<std::string> linkLocals;
    std::string link;
    swss::exec(std::string(IP_CMD) + " -o link show dev " + shellquote(dev), link);
    const std::string oldMac = linkMac(link);
    if (admin_up)
    {
        std::string addrs;
        if (swss::exec(std::string(IP_CMD) + " -6 -o address show dev " + shellquote(dev) + " scope link", addrs) == 0)
        {
            linkLocals = configuredLinkLocals(link, addrs);
        }
    }

    auto bringUp = [&]() {
        std::string out;
        EXEC_WITH_ERROR_THROW(link_set + " up", out);
        for (const auto &prefix : linkLocals)
        {
            out.clear();
            if (swss::exec(std::string(IP_CMD) + " -6 address add " + shellquote(prefix) + " dev " + shellquote(dev), out) != 0)
            {
                SWSS_LOG_WARN("Failed to restore %s on %s: %s", prefix.c_str(), dev.c_str(), out.c_str());
            }
        }
    };

    /*
     * Only this VLAN interface is cycled, so that its IPv6 link-local address
     * is regenerated from the new MAC. The shared Bridge is left alone, its
     * address included: taking it down takes every VLAN interface down, which
     * flaps the link-local addresses and routing sessions of the other SVIs.
     */
    EXEC_WITH_ERROR_THROW(link_set + " down", res);

    res.clear();
    try
    {
        EXEC_WITH_ERROR_THROW(link_set + " address " + shellquote(mac), res);
    }
    catch (const std::runtime_error &)
    {
        // Don't leave the SVI down behind a rejected address.
        if (admin_up)
        {
            try
            {
                bringUp();
            }
            catch (const std::runtime_error &)
            {
                SWSS_LOG_ERROR("Failed to bring %s back up", dev.c_str());
            }
        }
        throw;
    }

    // Move the bridge's local entry along with the MAC.
    std::string newMac = mac;
    std::transform(newMac.begin(), newMac.end(), newMac.begin(), ::tolower);
    setHostVlanFdb(vlan_id, "replace", newMac);
    if (oldMac != newMac)
    {
        setHostVlanFdb(vlan_id, "del", oldMac);
    }

    if (admin_up)
    {
        bringUp();
    }

    return true;
}

bool VlanMgr::addHostVlanMember(int vlan_id, const string &port_alias, const string& tagging_mode)
{
    SWSS_LOG_ENTER();

    std::string tagging_cmd;
    if (tagging_mode == "untagged" || tagging_mode == "priority_tagged")
    {
        tagging_cmd = "pvid untagged";
    }

    // The command should be generated as:
    // /bin/bash -c "/sbin/ip link set {{port_alias}} master Bridge &&
    //               /sbin/bridge vlan del vid 1 dev {{ port_alias }} &&
    //               /sbin/bridge vlan add vid {{vlan_id}} dev {{port_alias}} {{tagging_mode}}"
    ostringstream cmds, inner;
    inner << IP_CMD " link set " << shellquote(port_alias) << " master " DOT1Q_BRIDGE_NAME " && "
      BRIDGE_CMD " vlan del vid " DEFAULT_VLAN_ID " dev " << shellquote(port_alias) << " && "
      BRIDGE_CMD " vlan add vid " + std::to_string(vlan_id) + " dev " << shellquote(port_alias) << " " + tagging_cmd;
    cmds << BASH_CMD " -c " << shellquote(inner.str());

    std::string res;
    try
    {
        EXEC_WITH_ERROR_THROW(cmds.str(), res);
    }
    catch (const std::runtime_error& e)
    {
        // Race conidtion can happen with portchannel removal might happen
	// but state db is not updated yet so we can do retry instead of sending exception
	if (!port_alias.compare(0, strlen(LAG_PREFIX), LAG_PREFIX))
	{
            return false;
	}
        else
	{
            EXEC_WITH_ERROR_THROW(cmds.str(), res);
	}
    }

    return true;
}

bool VlanMgr::removeHostVlanMember(int vlan_id, const string &port_alias)
{
    SWSS_LOG_ENTER();

    // The command should be generated as:
    // /bin/bash -c '/sbin/bridge vlan del vid {{vlan_id}} dev {{port_alias}} &&
    //               ( vlanShow=$(/sbin/bridge vlan show dev {{port_alias}});
    //               ret=$?;
    //               if [ $ret -eq 0 ]; then
    //               if (! echo "$vlanShow" | grep -q {{port_alias}})
    //                 || (echo "$vlanShow" | grep -q None$)
    //                 || (echo "$vlanShow" | grep -q {{port_alias}}$); then
    //               /sbin/ip link set {{port_alias}} nomaster;
    //               fi;
    //               else exit $ret; fi )'

    // When port is not member of any VLAN, it shall be detached from Dot1Q bridge!
    ostringstream cmds, inner;
    inner << BRIDGE_CMD " vlan del vid " + std::to_string(vlan_id) + " dev " << shellquote(port_alias) << " && ( "
      "vlanShow=$(" BRIDGE_CMD " vlan show dev " << shellquote(port_alias) << "); "
      "ret=$?; "
      "if [ $ret -eq 0 ]; then "
      "if (! echo \"$vlanShow\" | " GREP_CMD " -q " << shellquote(port_alias) << ") "
      " || (echo \"$vlanShow\" | " GREP_CMD " -q None$) "
      " || (echo \"$vlanShow\" | " GREP_CMD " -q " << shellquote(port_alias) << "$); then "
      IP_CMD " link set " << shellquote(port_alias) << " nomaster; "
      "fi; "
      "else exit $ret; fi )";
    cmds << BASH_CMD " -c " << shellquote(inner.str());

    std::string res;
    try
    {
        EXEC_WITH_ERROR_THROW(cmds.str(), res);
    }
    catch (const std::runtime_error& e)
    {
        /*
         * "bridge vlan del" fails with "Operation not supported" when the
         * port is no longer attached to the bridge, e.g. because a port
         * channel enslaved it in the meantime. The kernel VLAN membership is
         * already gone then, so finish the removal instead of retrying the
         * command forever. Only do so when the kernel confirms it (the port
         * is gone, or its master is not the bridge): if the master can't be
         * read, the membership may still be there, so keep retrying.
         */
        string master;
        auto lookup = getNetdevMaster(port_alias, master);
        if (lookup == NetdevMasterLookup::NO_DEVICE ||
            (lookup == NetdevMasterLookup::FOUND && master != DOT1Q_BRIDGE_NAME))
        {
            string state = lookup == NetdevMasterLookup::NO_DEVICE ? "no such device" : "kernel master: '" + master + "'";
            SWSS_LOG_WARN("Port %s is not attached to %s (%s), treating its Vlan%d membership as already removed from the kernel: %s",
                          port_alias.c_str(), DOT1Q_BRIDGE_NAME, state.c_str(), vlan_id, e.what());
            return true;
        }
        if (lookup == NetdevMasterLookup::FAILED)
        {
            SWSS_LOG_WARN("Unable to look up the kernel master of port %s, retrying the Vlan%d member removal",
                          port_alias.c_str(), vlan_id);
        }
        throw;
    }

    return true;
}

/* Is the port configured as a port channel member (CONFIG_DB PORTCHANNEL_MEMBER)? */
bool VlanMgr::isConfiguredLagMember(const string &port_alias, string &lag_alias)
{
    vector<string> keys;
    m_cfgLagMemberTable.getKeys(keys);

    for (auto key: keys)
    {
        auto tokens = tokenize(key, config_db_key_delimiter);
        if (tokens.size() == 2 && tokens[1] == port_alias)
        {
            lag_alias = tokens[0];
            return true;
        }
    }

    return false;
}

bool VlanMgr::isVlanMacOk()
{
    return !!gMacAddress;
}

void VlanMgr::doVlanTask(Consumer &consumer)
{
    if (!isVlanMacOk())
    {
        SWSS_LOG_DEBUG("VLAN mac not ready, delaying VLAN task");
        return;
    }
    auto it = consumer.m_toSync.begin();

    while (it != consumer.m_toSync.end())
    {
        auto &t = it->second;

        string key = kfvKey(t);

        /* Ensure the key starts with "Vlan" otherwise ignore */
        if (strncmp(key.c_str(), VLAN_PREFIX, 4))
        {
            SWSS_LOG_ERROR("Invalid key format. No 'Vlan' prefix: %s", key.c_str());
            it = consumer.m_toSync.erase(it);
            continue;
        }

        int vlan_id;
        try
        {
            vlan_id = stoi(key.substr(4));
        }
        catch (...)
        {
            SWSS_LOG_ERROR("Invalid key format. Not a number after 'Vlan' prefix: %s", key.c_str());
            it = consumer.m_toSync.erase(it);
            continue;
        }

        string vlan_alias, port_alias;
        string op = kfvOp(t);

        if (op == SET_COMMAND)
        {
            bool warm_replay = m_vlanReplay.find(key) != m_vlanReplay.end();

            /*
             * The Consumer merges a SET with the previous task for the same
             * key, but a field removed from CONFIG_DB has no value in the
             * notification, so the merged task can keep a stale value (for
             * example an mtu that is being retried after the operator removed
             * it). Use the current desired row whenever it is available.
             */
            vector<FieldValueTuple> desired;
            if (m_cfgVlanTable.get(key, desired))
            {
                kfvFieldsValues(t) = desired;
            }

            string admin_status;
            bool has_admin_status = false;
            string mtu = DEFAULT_MTU_STR;
            string mac = gMacAddress.to_string();
            bool has_mac = false;
            string hostif_name = "";
            vector<FieldValueTuple> fvVector;
            string members;

            for (const auto &fv : kfvFieldsValues(t))
            {
                if (fvField(fv) == "mtu")
                {
                    mtu = fvValue(fv);
                }
                else if (fvField(fv) == "admin_status")
                {
                    admin_status = fvValue(fv);
                    has_admin_status = true;
                }
                else if (fvField(fv) == "members@")
                {
                    members = fvValue(fv);
                }
                else if (fvField(fv) == "mac")
                {
                    mac = fvValue(fv);
                    has_mac = true;
                }
                else if (fvField(fv) == "host_ifname")
                {
                    hostif_name = fvValue(fv);
                }
            }

            // Validate before creating or changing the host VLAN, and before
            // forwarding the value to APPL_DB.
            uint32_t mtu_value = 0;
            if (!parseMtu(mtu, mtu_value))
            {
                SWSS_LOG_ERROR("%s: invalid mtu '%s', discarding VLAN update", key.c_str(), mtu.c_str());
                it = consumer.m_toSync.erase(it);
                continue;
            }

            /*
             * The kernel refuses (ERANGE) an mtu above the Bridge's. A saved
             * config from an older image may still contain one: recover that
             * row once, when the daemon starts or replays, by clamping it to
             * the Bridge's mtu. A new over-limit write at runtime is rejected
             * like a malformed one, so the accepted host/APPL_DB value stays.
             */
            bool mtu_clamped = false;
            if (mtu_value > BRIDGE_MTU)
            {
                bool legacy = m_legacyMtuReplay.find(key) != m_legacyMtuReplay.end();
                if (!legacy)
                {
                    SWSS_LOG_ERROR("%s: mtu %u is above the maximum %d, rejecting VLAN update",
                                   key.c_str(), mtu_value, BRIDGE_MTU);
                    it = consumer.m_toSync.erase(it);
                    continue;
                }
                SWSS_LOG_WARN("%s: legacy mtu %u is above the maximum %d, clamping to %d",
                              key.c_str(), mtu_value, BRIDGE_MTU, BRIDGE_MTU);
                mtu_value = BRIDGE_MTU;
                mtu = DEFAULT_MTU_STR;
                mtu_clamped = true;
            }

            bool vlan_state_ok = isVlanStateOk(key);
            bool adopt_host_vlan = vlan_state_ok && m_vlans.find(key) == m_vlans.end();
            if (adopt_host_vlan)
            {
                // A retained APP_DB row records the base MAC from before replay.
                string appliedMac;
                if (m_appVlanTable.hget(key, "mac", appliedMac))
                {
                    m_hostVlanMacs.emplace(key, appliedMac);
                }
            }
            auto appliedMac = m_hostVlanMacs.find(key);
            bool baseMacChanged = appliedMac != m_hostVlanMacs.end() && appliedMac->second != mac;
            // Removing VLAN.mac is a change to the system MAC. A new VLAN
            // without an explicit base already starts with the system MAC.
            bool needsBaseMac = baseMacChanged || (has_mac && appliedMac == m_hostVlanMacs.end());
            bool replayBaseChange = warm_replay && vlan_state_ok && baseMacChanged;
            /* A warm replay keeps the host VLAN as it is until the update is applied. */
            bool skip_host_changes = warm_replay && vlan_state_ok;

            /*
             * If state is already set for this vlan, but it doesn't exist in m_vlans set,
             * just add it to m_vlans set and remove the request to skip disrupting Linux vlan.
             * Will hit this scenario for docker warm restart.
             *
             * Otherwise, it is new VLAN create or VLAN attribute update like admin_status/mtu change,
             * proceed with regular processing. A legacy over-limit mtu is processed even when
             * the state is ok. Replay a changed base MAC too, so the RIF can
             * inherit the latest base if the interface override is removed.
             */
            if (adopt_host_vlan)
            {
                if (!mtu_clamped && !replayBaseChange)
                {
                    SWSS_LOG_DEBUG("%s already created", kfvKey(t).c_str());
                    m_vlans.insert(key);
                    m_vlanReplay.erase(kfvKey(t));
                    it = consumer.m_toSync.erase(it);
                    continue;
                }
                SWSS_LOG_DEBUG("%s already created, reconciling VLAN attributes", key.c_str());
                skip_host_changes = true;
            }

            /* Add host VLAN when it has not been created. */
            if (m_vlans.find(key) == m_vlans.end())
            {
                if (!vlan_state_ok)
                {
                    addHostVlan(vlan_id);
                }
                /* Not again when the mtu below is retried */
                m_vlans.insert(key);
            }

            /*
             * Set the host VLAN mtu, on creation and on every change. The
             * VLAN netdev sits on the Bridge, whose mtu is fixed at
             * BRIDGE_MTU, so its members don't cap it. Without an mtu
             * field the VLAN goes back to the default, as in APPL_DB below.
             * If it fails, keep the update and retry it on the next pass, and
             * don't publish it, so that APPL_DB keeps the kernel's mtu.
             *
             * Do this before the admin state and MAC: those are unrelated host
             * changes and must not be repeated when only the mtu is retried.
             */
            if (!setHostVlanMtu(vlan_id, mtu_value))
            {
                it++;
                continue;
            }

            if (!skip_host_changes && has_admin_status)
            {
                setHostVlanAdminState(vlan_id, admin_status);
            }
            if (replayBaseChange || (!skip_host_changes && needsBaseMac))
            {
                // intfmgrd owns the SVI address while an interface override is configured.
                string overrideMac;
                bool hasOverride = m_cfgVlanIntfTable.hget(key, "mac_addr", overrideMac) &&
                                   !overrideMac.empty() && overrideMac != MacAddress().to_string();
                // Keep the live SVI intact while the override is active.
                // Publish the new fallback for intfmgrd and orchagent to inherit later.
                if (!hasOverride)
                {
                    setHostVlanMac(vlan_id, mac, admin_status != "down");
                }
                m_hostVlanMacs[key] = mac;
            }

            if (has_admin_status)
            {
                FieldValueTuple a("admin_status", admin_status);
                fvVector.push_back(a);
            }

            /* fvVector should not be empty */
            if (fvVector.empty())
            {
                FieldValueTuple a("admin_status",  "up");
                fvVector.push_back(a);
            }

            FieldValueTuple m("mtu", mtu);
            fvVector.push_back(m);

            FieldValueTuple mc("mac", mac);
            fvVector.push_back(mc);

            FieldValueTuple hostif_name_fvt("host_ifname", hostif_name);
            fvVector.push_back(hostif_name_fvt);

            m_appVlanTableProducer.set(key, fvVector);

            fvVector.clear();
            FieldValueTuple s("state", "ok");
            fvVector.push_back(s);
            m_stateVlanTable.set(key, fvVector);

            /* The replay entry is done only once the clamped value is published. */
            m_vlanReplay.erase(kfvKey(t));
            m_legacyMtuReplay.erase(key);

            it = consumer.m_toSync.erase(it);

            /*
             * Members configured together with VLAN in untagged mode.
             * This is to be compatible with access VLAN configuration from minigraph.
             */
            if (!members.empty())
            {
                processUntaggedVlanMembers(key, members);
            }
        }
        else if (op == DEL_COMMAND)
        {
            if (m_vlans.find(key) != m_vlans.end())
            {
                removeHostVlan(vlan_id);
                m_vlans.erase(key);
                m_hostVlanMacs.erase(key);
                m_appVlanTableProducer.del(key);
                m_stateVlanTable.del(key);
            }
            else
            {
                SWSS_LOG_ERROR("%s doesn't exist", key.c_str());
            }
            SWSS_LOG_DEBUG("%s", (consumer.dumpTuple(t)).c_str());
            it = consumer.m_toSync.erase(it);
        }
        else
        {
            SWSS_LOG_ERROR("Unknown operation type %s", op.c_str());
            SWSS_LOG_DEBUG("%s", (consumer.dumpTuple(t)).c_str());
            it = consumer.m_toSync.erase(it);
        }
    }
    if (!replayDone && m_vlanReplay.empty() &&
        m_vlanMemberReplay.empty() &&
        WarmStart::isWarmStart())
    {
        replayDone = true;
        WarmStart::setWarmStartState("vlanmgrd", WarmStart::REPLAYED);
        SWSS_LOG_NOTICE("vlanmgr warmstart state set to REPLAYED");
        WarmStart::setWarmStartState("vlanmgrd", WarmStart::RECONCILED);
        SWSS_LOG_NOTICE("vlanmgr warmstart state set to RECONCILED");
    }
}

bool VlanMgr::isMemberStateOk(const string &alias)
{
    vector<FieldValueTuple> temp;

    if (!alias.compare(0, strlen(LAG_PREFIX), LAG_PREFIX))
    {
        if (m_stateLagTable.get(alias, temp))
        {
            SWSS_LOG_DEBUG("%s is ready", alias.c_str());
            return true;
        }
    }
    else if (m_statePortTable.get(alias, temp))
    {
        auto state_opt = swss::fvsGetValue(temp, "state", true);
        if (!state_opt)
        {
            return false;
        }
        SWSS_LOG_DEBUG("%s is ready", alias.c_str());
        return true;
    }
    SWSS_LOG_DEBUG("%s is not ready", alias.c_str());
    return false;
}

bool VlanMgr::isVlanStateOk(const string &alias)
{
    vector<FieldValueTuple> temp;

    if (!alias.compare(0, strlen(VLAN_PREFIX), VLAN_PREFIX))
    {
        if (m_stateVlanTable.get(alias, temp))
        {
            SWSS_LOG_DEBUG("%s is ready", alias.c_str());
            return true;
        }
    }
    SWSS_LOG_DEBUG("%s is not ready", alias.c_str());
    return false;
}

bool VlanMgr::isVlanMemberStateOk(const string &vlanMemberKey)
{
    vector<FieldValueTuple> temp;

    if (m_stateVlanMemberTable.get(vlanMemberKey, temp))
    {
        SWSS_LOG_DEBUG("%s is ready", vlanMemberKey.c_str());
        return true;
    }
    return false;
}

/*
 * members is grouped in format like
 * "Ethernet1,Ethernet2,Ethernet3,Ethernet4,Ethernet5,Ethernet6,
 * Ethernet7,Ethernet8,Ethernet9,Ethernet10,Ethernet11,Ethernet12,
 * Ethernet13,Ethernet14,Ethernet15,Ethernet16,Ethernet17,Ethernet18,
 * Ethernet19,Ethernet20,Ethernet21,Ethernet22,Ethernet23,Ethernet24"
 */
void VlanMgr::processUntaggedVlanMembers(string vlan, const string &members)
{

    auto consumer_it = m_consumerMap.find(CFG_VLAN_MEMBER_TABLE_NAME);
    if (consumer_it == m_consumerMap.end())
    {
        SWSS_LOG_ERROR("Failed to find tableName:%s", CFG_VLAN_MEMBER_TABLE_NAME);
        return;
    }
    auto& consumer = static_cast<Consumer &>(*consumer_it->second);

    vector<string> vlanMembers = tokenize(members, ',');

    for (auto vlanMember : vlanMembers)
    {
        string member_key = vlan + CONFIGDB_KEY_SEPARATOR + vlanMember;

        /* Directly put it into consumer.m_toSync map */
        if (consumer.m_toSync.find(member_key) == consumer.m_toSync.end())
        {
            vector<FieldValueTuple> fvVector;
            FieldValueTuple t("tagging_mode", "untagged");
            fvVector.push_back(t);
            KeyOpFieldsValuesTuple tuple = make_tuple(member_key, SET_COMMAND, fvVector);
            consumer.addToSync(tuple);
            SWSS_LOG_DEBUG("%s", (consumer.dumpTuple(tuple)).c_str());
        }
        /*
         * There is pending task from consumer pipe, in this case just skip it.
         */
        else
        {
            SWSS_LOG_WARN("Duplicate key %s found in table:%s", member_key.c_str(), CFG_VLAN_MEMBER_TABLE_NAME);
            continue;
        }
    }

    doTask(consumer);
    return;
}

void VlanMgr::doVlanMemberTask(Consumer &consumer)
{
    auto it = consumer.m_toSync.begin();
    while (it != consumer.m_toSync.end())
    {
        auto &t = it->second;

        string key = kfvKey(t);

        /* Ensure the key starts with "Vlan" otherwise ignore */
        if (strncmp(key.c_str(), VLAN_PREFIX, 4))
        {
            SWSS_LOG_ERROR("Invalid key format. No 'Vlan' prefix: %s", key.c_str());
            it = consumer.m_toSync.erase(it);
            continue;
        }

        key = key.substr(4);
        size_t found = key.find(CONFIGDB_KEY_SEPARATOR);
        int vlan_id;
        string vlan_alias, port_alias;
        if (found != string::npos)
        {
            vlan_id = stoi(key.substr(0, found));
            port_alias = key.substr(found+1);
        }
        else
        {
            SWSS_LOG_ERROR("Invalid key format. No member port is presented: %s",
                           kfvKey(t).c_str());
            it = consumer.m_toSync.erase(it);
            continue;
        }

        vlan_alias = VLAN_PREFIX + to_string(vlan_id);
        string op = kfvOp(t);

       // TODO:  store port/lag/VLAN data in local data structure and perform more validations.
        if (op == SET_COMMAND)
        {
             if (isVlanMemberStateOk(kfvKey(t)))
             {
                SWSS_LOG_DEBUG("%s already set", kfvKey(t).c_str());
                m_vlanMemberReplay.erase(kfvKey(t));
                it = consumer.m_toSync.erase(it);
                continue;
             }

            /* Don't proceed if member port/lag is not ready yet */
            if (!isMemberStateOk(port_alias) || !isVlanStateOk(vlan_alias))
            {
                SWSS_LOG_DEBUG("%s not ready, delaying", kfvKey(t).c_str());
                it++;
                continue;
            }
            string tagging_mode = "untagged";

            for (auto i : kfvFieldsValues(t))
            {
                if (fvField(i) == "tagging_mode")
                {
                    tagging_mode = fvValue(i);
                }
            }

            if (tagging_mode != "untagged" &&
                tagging_mode != "tagged"   &&
                tagging_mode != "priority_tagged")
            {
                SWSS_LOG_ERROR("Wrong tagging_mode '%s' for key: %s", tagging_mode.c_str(), kfvKey(t).c_str());
                it = consumer.m_toSync.erase(it);
                continue;
            }

            /*
             * A port that is a port channel member (configured in
             * PORTCHANNEL_MEMBER, or whose kernel master is a port channel)
             * can't be a VLAN member too: "ip link set master Bridge" would
             * silently steal it from the team and leave the kernel and the
             * ASIC disagreeing (the CLI rejects this combination). Defer the
             * VLAN membership until the port leaves the port channel; the
             * retry happens on every select timeout. The config check makes
             * the outcome deterministic when both memberships are written at
             * once, the kernel check covers a membership teammgrd applied
             * before the config was visible here.
             */
            if (port_alias.compare(0, strlen(LAG_PREFIX), LAG_PREFIX) != 0)
            {
                string lag_alias, master, reason;
                if (isConfiguredLagMember(port_alias, lag_alias))
                {
                    reason = "it is configured in PORTCHANNEL_MEMBER|" + lag_alias;
                }
                else
                {
                    auto lookup = getNetdevMaster(port_alias, master);
                    if (lookup == NetdevMasterLookup::FOUND &&
                        !master.empty() && master != DOT1Q_BRIDGE_NAME)
                    {
                        reason = "its kernel master is " + master;
                    }
                    else if (lookup == NetdevMasterLookup::FAILED)
                    {
                        /* It may still be enslaved by a port channel: don't steal it on a guess */
                        reason = "its kernel master could not be looked up";
                    }
                }
                if (!reason.empty())
                {
                    if (m_deferredVlanMembers.insert(kfvKey(t)).second)
                    {
                        SWSS_LOG_WARN("Deferring VLAN member %s because %s, until the port is out of any port channel",
                                      kfvKey(t).c_str(), reason.c_str());
                    }
                    it++;
                    continue;
                }
            }

            if (addHostVlanMember(vlan_id, port_alias, tagging_mode))
            {
                key = VLAN_PREFIX + to_string(vlan_id);
                key += DEFAULT_KEY_SEPARATOR;
                key += port_alias;
                m_appVlanMemberTableProducer.set(key, kfvFieldsValues(t));

                vector<FieldValueTuple> fvVector;
                FieldValueTuple s("state", "ok");
                fvVector.push_back(s);
                m_stateVlanMemberTable.set(kfvKey(t), fvVector);

                m_vlanMemberReplay.erase(kfvKey(t));
                m_PortVlanMember[port_alias][vlan_alias] = tagging_mode;
                if (m_deferredVlanMembers.erase(kfvKey(t)))
                {
                    SWSS_LOG_NOTICE("Added the deferred VLAN member %s", kfvKey(t).c_str());
                }
            }
            else
            {
                SWSS_LOG_INFO("Netdevice for  %s not ready, delaying", kfvKey(t).c_str());
                it++;
                continue;
            }
        }
        else if (op == DEL_COMMAND)
        {
            if (m_deferredVlanMembers.erase(kfvKey(t)))
            {
                SWSS_LOG_NOTICE("Deferred VLAN member %s was removed from the config", kfvKey(t).c_str());
            }
            if (isVlanMemberStateOk(kfvKey(t)))
            {
                removeHostVlanMember(vlan_id, port_alias);
                key = VLAN_PREFIX + to_string(vlan_id);
                key += DEFAULT_KEY_SEPARATOR;
                key += port_alias;
                m_appVlanMemberTableProducer.del(key);
                m_stateVlanMemberTable.del(kfvKey(t));
                m_PortVlanMember[port_alias].erase(vlan_alias);
            }
            else
            {
                SWSS_LOG_DEBUG("%s doesn't exist", kfvKey(t).c_str());
            }
            SWSS_LOG_DEBUG("%s", (consumer.dumpTuple(t)).c_str());
        }
        else
        {
            SWSS_LOG_ERROR("Unknown operation type %s", op.c_str());
        }
        /* Other than the case of member port/lag is not ready, no retry will be performed */
        it = consumer.m_toSync.erase(it);
    }
    if (!replayDone && m_vlanMemberReplay.empty() &&
        WarmStart::isWarmStart())
    {
        replayDone = true;
        WarmStart::setWarmStartState("vlanmgrd", WarmStart::REPLAYED);
        SWSS_LOG_NOTICE("vlanmgr warmstart state set to REPLAYED");
        WarmStart::setWarmStartState("vlanmgrd", WarmStart::RECONCILED);
        SWSS_LOG_NOTICE("vlanmgr warmstart state set to RECONCILED");

    }
}

void VlanMgr::doVlanPacPortTask(Consumer &consumer)
{
    SWSS_LOG_ENTER();

    auto it = consumer.m_toSync.begin();
    while (it != consumer.m_toSync.end())
    {
        auto &t = it->second;
        string alias = kfvKey(t);
        string op = kfvOp(t);

        SWSS_LOG_DEBUG("processing %s operation %s", alias.c_str(),
                                   op.empty() ? "none" : op.c_str());

        if (op == SET_COMMAND)
        {
            string learn_mode;
            for (auto i : kfvFieldsValues(t))
            {
                if (fvField(i) == "learn_mode")
                {
                    learn_mode = fvValue(i);
                }
            }
            if (!learn_mode.empty())
            {
                SWSS_LOG_NOTICE("set port learn mode port %s learn_mode %s\n", alias.c_str(), learn_mode.c_str());
                vector<FieldValueTuple> fvVector;
                FieldValueTuple portLearnMode("learn_mode", learn_mode);
                fvVector.push_back(portLearnMode);
                m_appPortTableProducer.set(alias, fvVector);
            }
        }
        else if (op == DEL_COMMAND)
        {
            if (isMemberStateOk(alias))
            {
                vector<FieldValueTuple> fvVector;
                FieldValueTuple portLearnMode("learn_mode", "hardware");
                fvVector.push_back(portLearnMode);
                m_appPortTableProducer.set(alias, fvVector);
            }
        }
        it = consumer.m_toSync.erase(it);
    }
}

void VlanMgr::doVlanPacFdbTask(Consumer &consumer)
{
    auto it = consumer.m_toSync.begin();

    while (it != consumer.m_toSync.end())
    {
        KeyOpFieldsValuesTuple t = it->second;

        /* format: <VLAN_name>|<MAC_address> */
        vector<string> keys = tokenize(kfvKey(t), config_db_key_delimiter, 1);
        /* keys[0] is vlan as (Vlan10) and keys[1] is mac as (00-00-00-00-00-00) */
        string op = kfvOp(t);

        SWSS_LOG_NOTICE("VlanMgr process static MAC vlan: %s mac: %s ", keys[0].c_str(), keys[1].c_str());

        int vlan_id;
        vlan_id = stoi(keys[0].substr(4));

        if (!m_vlans.count(keys[0]))
        {
            SWSS_LOG_NOTICE("Vlan %s not available yet, mac %s", keys[0].c_str(), keys[1].c_str());
            it++;
            continue;
        }

        MacAddress mac = MacAddress(keys[1]);

        string key = VLAN_PREFIX + to_string(vlan_id);
        key += DEFAULT_KEY_SEPARATOR;
        key += mac.to_string();

        if (op == SET_COMMAND)
        {
            string port, discard = "false", type = "static";
            for (auto i : kfvFieldsValues(t))
            {
                if (fvField(i) == "port")
                {
                    port = fvValue(i);
                }
                if (fvField(i) == "discard")
                {
                    discard = fvValue(i);
                }
                if (fvField(i) == "type")
                {
                    type = fvValue(i);
                }
            }
            SWSS_LOG_NOTICE("PAC FDB SET %s port %s discard %s type %s\n",
                key.c_str(), port.c_str(), discard.c_str(), type.c_str());
            vector<FieldValueTuple> fvVector;
            FieldValueTuple p("port", port);
            fvVector.push_back(p);
            FieldValueTuple t("type", type);
            fvVector.push_back(t);
            FieldValueTuple d("discard", discard);
            fvVector.push_back(d);

            m_appFdbTableProducer.set(key, fvVector);
        }
        else if (op == DEL_COMMAND)
        {
            m_appFdbTableProducer.del(key);
        }
        it = consumer.m_toSync.erase(it);
    }
}

void VlanMgr::doVlanPacVlanMemberTask(Consumer &consumer)
{
    auto it = consumer.m_toSync.begin();
    while (it != consumer.m_toSync.end())
    {
        auto &t = it->second;

        string key = kfvKey(t);

        key = key.substr(4);
        size_t found = key.find(CONFIGDB_KEY_SEPARATOR);
        int vlan_id = 0;
        string vlan_alias, port_alias;
        if (found != string::npos)
        {
            vlan_id = stoi(key.substr(0, found));
            port_alias = key.substr(found+1);
        }

        vlan_alias = VLAN_PREFIX + to_string(vlan_id);
        string op = kfvOp(t);

        if (op == SET_COMMAND)
        {
            /* Don't proceed if member port/lag is not ready yet */
            if (!isMemberStateOk(port_alias) || !isVlanStateOk(vlan_alias))
            {
                SWSS_LOG_DEBUG("%s not ready, delaying", kfvKey(t).c_str());
                it++;
                continue;
            }
            string tagging_mode = "untagged";
            auto vlans = m_PortVlanMember[port_alias];
            for (const auto& vlan : vlans)
            {
                string vlan_alias = vlan.first;
                removePortFromVlan(port_alias, vlan_alias);
            }
            SWSS_LOG_NOTICE("Add Vlan Member key: %s", kfvKey(t).c_str());
            if (addHostVlanMember(vlan_id, port_alias, tagging_mode))
            {
                key = VLAN_PREFIX + to_string(vlan_id);
                key += DEFAULT_KEY_SEPARATOR;
                key += port_alias;
                vector<FieldValueTuple> fvVector = kfvFieldsValues(t);
                FieldValueTuple s("dynamic", "yes");
                fvVector.push_back(s);
                m_appVlanMemberTableProducer.set(key, fvVector);

                vector<FieldValueTuple> fvVector1;
                FieldValueTuple s1("state", "ok");
                fvVector.push_back(s1);
                m_stateVlanMemberTable.set(kfvKey(t), fvVector);
            }
        }
        else if (op == DEL_COMMAND)
        {
            if (isVlanMemberStateOk(kfvKey(t)))
            {
                SWSS_LOG_NOTICE("Remove Vlan Member key: %s", kfvKey(t).c_str());
                removeHostVlanMember(vlan_id, port_alias);
                key = VLAN_PREFIX + to_string(vlan_id);
                key += DEFAULT_KEY_SEPARATOR;
                key += port_alias;
                m_appVlanMemberTableProducer.del(key);
                m_stateVlanMemberTable.del(kfvKey(t));
            }

            auto vlans = m_PortVlanMember[port_alias];
            for (const auto& vlan : vlans)
            {
                string vlan_alias = vlan.first;
                string tagging_mode = vlan.second;
                SWSS_LOG_NOTICE("Add Vlan Member vlan: %s port %s tagging_mode %s",
                    vlan_alias.c_str(), port_alias.c_str(), tagging_mode.c_str());
                addPortToVlan(port_alias, vlan_alias, tagging_mode);
            }
        }
        /* Other than the case of member port/lag is not ready, no retry will be performed */
        it = consumer.m_toSync.erase(it);
    }
}

void VlanMgr::addPortToVlan(const std::string& membername, const std::string& vlan_alias,
        const std::string& tagging_mode)
{
    SWSS_LOG_NOTICE("member %s vlan %s tagging_mode %s",
        membername.c_str(), vlan_alias.c_str(), tagging_mode.c_str());
    int vlan_id = stoi(vlan_alias.substr(4));
    if (addHostVlanMember(vlan_id, membername, tagging_mode))
    {
        std::string key = VLAN_PREFIX + to_string(vlan_id);
        key += DEFAULT_KEY_SEPARATOR;
        key += membername;
        vector<FieldValueTuple> fvVector;
        FieldValueTuple s("tagging_mode", tagging_mode);
        fvVector.push_back(s);
        FieldValueTuple s1("dynamic", "no");
        fvVector.push_back(s1);
        SWSS_LOG_INFO("key: %s\n", key.c_str());
        m_appVlanMemberTableProducer.set(key, fvVector);

        vector<FieldValueTuple> fvVector1;
        FieldValueTuple s2("state", "ok");
        fvVector1.push_back(s2);
        key = VLAN_PREFIX + to_string(vlan_id);
        key += '|';
        key += membername;
        m_stateVlanMemberTable.set(key, fvVector1);
    }
}

void VlanMgr::removePortFromVlan(const std::string& membername, const std::string& vlan_alias)
{
    SWSS_LOG_NOTICE("member %s vlan %s",
        membername.c_str(), vlan_alias.c_str());
    int vlan_id = stoi(vlan_alias.substr(4));
    std::string key = VLAN_PREFIX + to_string(vlan_id);
    key += '|';
    key += membername;
    if (isVlanMemberStateOk(key))
    {
        key = VLAN_PREFIX + to_string(vlan_id);
        key += ':';
        key += membername;
        SWSS_LOG_INFO("key: %s\n", key.c_str());
        m_appVlanMemberTableProducer.del(key);

        key = VLAN_PREFIX + to_string(vlan_id);
        key += '|';
        key += membername;
        m_stateVlanMemberTable.del(key);
    }
}

void VlanMgr::doTask(Consumer &consumer)
{
    SWSS_LOG_ENTER();

    string table_name = consumer.getTableName();

    if (table_name == CFG_VLAN_TABLE_NAME)
    {
        doVlanTask(consumer);
    }
    else if (table_name == CFG_VLAN_MEMBER_TABLE_NAME)
    {
        doVlanMemberTask(consumer);
    }
    else if (table_name == STATE_OPER_PORT_TABLE_NAME)
    {
        doVlanPacPortTask(consumer);
    }
    else if (table_name == STATE_OPER_FDB_TABLE_NAME)
    {
        doVlanPacFdbTask(consumer);
    }
    else if (table_name == STATE_OPER_VLAN_MEMBER_TABLE_NAME)
    {
        doVlanPacVlanMemberTask(consumer);
    }
    else
    {
        SWSS_LOG_ERROR("Unknown config table %s ", table_name.c_str());
        throw runtime_error("VlanMgr doTask failure.");
    }
}
