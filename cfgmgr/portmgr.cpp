#include "logger.h"
#include "dbconnector.h"
#include "producerstatetable.h"
#include "tokenize.h"
#include "ipprefix.h"
#include "portmgr.h"
#include "exec.h"
#include "shellcmd.h"
#include <limits>
#include <swss/redisutility.h>

using namespace std;
using namespace swss;

namespace
{

bool parsePortIndexAndFirstLane(const vector<FieldValueTuple> &fvs, uint32_t &index, uint32_t &firstLane)
{
    string indexStr;
    string lanesStr;
    for (const auto &fv : fvs)
    {
        if (fvField(fv) == "index")
        {
            indexStr = fvValue(fv);
        }
        else if (fvField(fv) == "lanes")
        {
            lanesStr = fvValue(fv);
        }
    }

    if (indexStr.empty() || lanesStr.empty())
    {
        return false;
    }

    try
    {
        index = static_cast<uint32_t>(std::stoul(indexStr));
        auto laneTokens = tokenize(lanesStr, ',');
        if (laneTokens.empty())
        {
            return false;
        }
        firstLane = std::numeric_limits<uint32_t>::max();
        for (const auto &tok : laneTokens)
        {
            uint32_t lane = static_cast<uint32_t>(std::stoul(tok));
            if (lane < firstLane)
            {
                firstLane = lane;
            }
        }
        return true;
    }
    catch (const std::exception &)
    {
        return false;
    }
}

/*
 * Consumer::m_toSync is ordered lexicographically by port alias, so e.g.
 * Ethernet10 and Ethernet11 sort before Ethernet8 and Ethernet9. Publish new
 * breakout children of the same front-panel port (same index) lowest first
 * lane first so APPL_DB receives the port macro's base lane before its higher
 * siblings.
 */
bool hasPendingLowerLaneSet(const SyncMap &taskMap, const std::set<std::string> &configuredPorts,
                            const string &alias, const KeyOpFieldsValuesTuple &t)
{
    uint32_t index = 0;
    uint32_t firstLane = 0;
    if (!parsePortIndexAndFirstLane(kfvFieldsValues(t), index, firstLane))
    {
        return false;
    }

    for (const auto &entry : taskMap)
    {
        const auto &otherAlias = entry.first;
        const auto &otherTask = entry.second;
        if (otherAlias == alias || kfvOp(otherTask) != SET_COMMAND ||
            configuredPorts.find(otherAlias) != configuredPorts.end())
        {
            continue;
        }

        uint32_t otherIndex = 0;
        uint32_t otherFirstLane = 0;
        if (parsePortIndexAndFirstLane(kfvFieldsValues(otherTask), otherIndex, otherFirstLane) &&
            otherIndex == index && otherFirstLane < firstLane)
        {
            return true;
        }
    }

    return false;
}

} // namespace

PortMgr::PortMgr(DBConnector *cfgDb, DBConnector *appDb, DBConnector *stateDb, const vector<string> &tableNames) :
        Orch(cfgDb, tableNames),
        m_cfgPortTable(cfgDb, CFG_PORT_TABLE_NAME),
        m_cfgSendToIngressPortTable(cfgDb, CFG_SEND_TO_INGRESS_PORT_TABLE_NAME),
        m_cfgLagMemberTable(cfgDb, CFG_LAG_MEMBER_TABLE_NAME),
        m_statePortTable(stateDb, STATE_PORT_TABLE_NAME),
        m_appLagMemberTable(appDb, APP_LAG_MEMBER_TABLE_NAME),
        m_appSendToIngressPortTable(appDb, APP_SEND_TO_INGRESS_PORT_TABLE_NAME),
        m_appPortTable(appDb, APP_PORT_TABLE_NAME)
{
}

bool PortMgr::setPortMtu(const string &alias, const string &mtu)
{
    stringstream cmd;
    string res, cmd_str;

    // ip link set dev <port_name> mtu <mtu>
    cmd << IP_CMD << " link set dev " << shellquote(alias) << " mtu " << shellquote(mtu);
    cmd_str = cmd.str();
    int ret = swss::exec(cmd_str, res);
    if (!ret)
    {
        // Set the port MTU in application database to update both
        // the port MTU and possibly the port based router interface MTU
        return writeConfigToAppDb(alias, "mtu", mtu);
    }
    else if (!isPortStateOk(alias))
    {
        // Can happen when a DEL notification is sent by portmgrd immediately followed by a new SET notif
        SWSS_LOG_WARN("Setting mtu to alias:%s netdev failed with cmd:%s, rc:%d, error:%s", alias.c_str(), cmd_str.c_str(), ret, res.c_str());
        return false;
    }
    else
    {
        // This failure can happen on PortChannels during system startup.  A PortChannel enslaves
        // members before a default MTU is set on the port (set in this file, not via the config!).
        // Therefore this error is always emitted on startup for portchannel members.
        // In theory we shouldn't log in this case, the correct fix is to detect the
        // port is part of a portchannel and not even try this but that is rejected for
        // possible performance implications.
        SWSS_LOG_WARN("Setting mtu to alias:%s netdev failed (isPortStateOk=true) with cmd:%s, rc:%d, error:%s", alias.c_str(), cmd_str.c_str(), ret, res.c_str());
        return false;
    }
    return true;
}

bool PortMgr::setPortAdminStatus(const string &alias, const bool up)
{
    stringstream cmd;
    string res, cmd_str;

    // ip link set dev <port_name> [up|down]
    cmd << IP_CMD << " link set dev " << shellquote(alias) << (up ? " up" : " down");
    cmd_str = cmd.str();
    int ret = swss::exec(cmd_str, res);
    if (!ret)
    {
        return writeConfigToAppDb(alias, "admin_status", (up ? "up" : "down"));
    }
    else if (!isPortStateOk(alias))
    {
        // Can happen when a DEL notification is sent by portmgrd immediately followed by a new SET notification
        SWSS_LOG_WARN("Setting admin_status to alias:%s netdev failed with cmd%s, rc:%d, error:%s", alias.c_str(), cmd_str.c_str(), ret, res.c_str());
        return false;
    }
    else
    {
        throw runtime_error(cmd_str + " : " + res);
    }
    return true;
}

bool PortMgr::isPortStateOk(const string &alias)
{
    vector<FieldValueTuple> temp;

    if (m_statePortTable.get(alias, temp))
    {
        auto state_opt = swss::fvsGetValue(temp, "state", true);
        if (!state_opt)
        {
            return false;
        }

        SWSS_LOG_INFO("Port %s is ready", alias.c_str());
        return true;
    }

    return false;
}

void PortMgr::doSendToIngressPortTask(Consumer &consumer)
{
    SWSS_LOG_ENTER();
    auto it = consumer.m_toSync.begin();
    while (it != consumer.m_toSync.end())
    {
        KeyOpFieldsValuesTuple t = it->second;

        string alias = kfvKey(t);
        string op = kfvOp(t);
        auto fvs = kfvFieldsValues(t);

        if (op == SET_COMMAND)
        {
            SWSS_LOG_NOTICE("Add SendToIngress Port: %s",
                            alias.c_str());
            m_appSendToIngressPortTable.set(alias, fvs);
        }
        else if (op == DEL_COMMAND)
        {
            SWSS_LOG_NOTICE("Removing SendToIngress Port: %s",
                                alias.c_str());
            m_appSendToIngressPortTable.del(alias);
        }
        else
        {
            SWSS_LOG_ERROR("Unknown operation type %s", op.c_str());
        }
        it = consumer.m_toSync.erase(it);
    }

}

void PortMgr::doTask(Consumer &consumer)
{
    SWSS_LOG_ENTER();

    auto table = consumer.getTableName();
    if (table == CFG_SEND_TO_INGRESS_PORT_TABLE_NAME)
    {
        doSendToIngressPortTask(consumer);
        return;
    }

    auto it = consumer.m_toSync.begin();
    bool portSetDeferred = false;
    bool portSetWritten = false;
    while (it != consumer.m_toSync.end())
    {
        KeyOpFieldsValuesTuple t = it->second;

        string alias = kfvKey(t);
        string op = kfvOp(t);

        if (op == SET_COMMAND)
        {
            /* portOk=true indicates that the port has been created in kernel.
             * We should not call any ip command if portOk=false. However, it is
             * valid to put port configuration to APP DB which will trigger port creation in kernel.
             */
            bool portOk = isPortStateOk(alias);

            string admin_status, mtu;
            std::vector<FieldValueTuple> field_values;

            bool configured = (m_portList.find(alias) != m_portList.end());

            /* If this is the first time we set port settings
             * assign default admin status and mtu
             */
            if (!configured)
            {
                if (hasPendingLowerLaneSet(consumer.m_toSync, m_portList, alias, t))
                {
                    portSetDeferred = true;
                    while (it != consumer.m_toSync.end() && it->first == alias)
                    {
                        it++;
                    }
                    continue;
                }

                admin_status = DEFAULT_ADMIN_STATUS_STR;
                mtu = DEFAULT_MTU_STR;

                m_portList.insert(alias);
                portSetWritten = true;
            }
            else if (!portOk)
            {
                it++;
                continue;
            }

            for (auto i : kfvFieldsValues(t))
            {
                if (fvField(i) == "mtu")
                {
                    mtu = fvValue(i);
                }
                else if (fvField(i) == "admin_status")
                {
                    admin_status = fvValue(i);
                }
                else
                {
                    field_values.emplace_back(i);
                }
            }

            if (!portOk)
            {
                // Port configuration is handled by the orchagent. If the configuration is written to the APP DB using
                // multiple Redis write commands, the orchagent may receive a partial configuration and create a port
                // with incorrect settings.
                field_values.emplace_back("mtu", mtu);
                field_values.emplace_back("admin_status", admin_status);
            }

            if (field_values.size())
            {
                writeConfigToAppDb(alias, field_values);
            }

            if (!portOk)
            {
                SWSS_LOG_INFO("Port %s is not ready, pending...", alias.c_str());

                /* Retry setting these params after the netdev is created */
                field_values.clear();
                field_values.emplace_back("mtu", mtu);
                field_values.emplace_back("admin_status", admin_status);
                it->second = KeyOpFieldsValuesTuple{alias, SET_COMMAND, field_values};
                it++;
                continue;
            }

            if (!mtu.empty())
            {
                setPortMtu(alias, mtu);
                SWSS_LOG_NOTICE("Configure %s MTU to %s", alias.c_str(), mtu.c_str());
            }

            if (!admin_status.empty())
            {
                bool defer_admin_up = false;

                if (admin_status == "up")
                {
                    std::string lag, master;
                    if (isConfiguredLagMember(alias, lag))
                    {
                        auto lookup = getNetdevMaster(alias, master);
                        /* Defer only while the member is not yet enslaved by its
                         * configured LAG. teammgrd sets members down before teamd
                         * enslaves them and then applies the configured admin
                         * status. Raising the netdev in that window makes the
                         * kernel reject the first team enslave with EBUSY. Once
                         * the kernel master is the LAG, an admin up from the CLI
                         * must be applied here: teammgrd ignores an already
                         * enslaved member. */
                        if (lookup != NetdevMasterLookup::FOUND || master != lag)
                        {
                            defer_admin_up = true;
                            writeConfigToAppDb(alias, "admin_status", admin_status);
                            SWSS_LOG_NOTICE("Deferring %s admin status to teammgrd because it is not yet enslaved by %s",
                                            alias.c_str(), lag.c_str());
                        }
                    }
                }

                if (!defer_admin_up)
                {
                    setPortAdminStatus(alias, admin_status == "up");
                    SWSS_LOG_NOTICE("Configure %s admin status to %s", alias.c_str(), admin_status.c_str());
                }
            }
        }
        else if (op == DEL_COMMAND)
        {
            /* teammgrd also writes APP_PORT_TABLE: when a PortChannel member is
             * removed it restores the member's admin_status and mtu there. If
             * this DEL runs first, teammgrd's later SET re-creates the row and
             * orchagent never removes the port. Keep the DEL pending until
             * teamsyncd has removed the member from APP_LAG_MEMBER_TABLE.
             */
            if (isPortPartOfLag(alias))
            {
                SWSS_LOG_NOTICE("Port %s is still a LAG member in APPL_DB, deferring deletion", alias.c_str());
                it++;
                continue;
            }
            SWSS_LOG_NOTICE("Delete Port: %s", alias.c_str());
            m_appPortTable.del(alias);
            m_portList.erase(alias);
        }

        it = consumer.m_toSync.erase(it);
    }

    if (portSetDeferred && portSetWritten)
    {
        doTask(consumer);
    }
}

bool PortMgr::isConfiguredLagMember(const string &alias, string &lag)
{
    SWSS_LOG_ENTER();

    vector<string> keys;
    m_cfgLagMemberTable.getKeys(keys);
    for (const auto &key : keys)
    {
        auto tokens = tokenize(key, config_db_key_delimiter);
        if (tokens.size() == 2 && tokens[1] == alias)
        {
            lag = tokens[0];
            return true;
        }
    }

    return false;
}

bool PortMgr::isPortPartOfLag(const string &alias)
{
    SWSS_LOG_ENTER();

    vector<string> keys;
    m_appLagMemberTable.getKeys(keys);
    for (const auto &key : keys)
    {
        auto tokens = tokenize(key, delimiter);
        if (tokens.size() == 2 && tokens[1] == alias)
        {
            return true;
        }
    }

    return false;
}

bool PortMgr::writeConfigToAppDb(const std::string &alias, const std::string &field, const std::string &value)
{
    vector<FieldValueTuple> fvs;
    FieldValueTuple fv(field, value);
    fvs.push_back(fv);
    m_appPortTable.set(alias, fvs);

    return true;
}

bool PortMgr::writeConfigToAppDb(const std::string &alias, std::vector<FieldValueTuple> &field_values)
{
    m_appPortTable.set(alias, field_values);
    return true;
}
