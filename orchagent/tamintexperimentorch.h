#pragma once

#include <array>
#include <functional>
#include <vector>

#include <sai.h>

#include "orch.h"

namespace swss { class Port; }

class TamIntExperimentOrch final : public Orch
{
public:
    TamIntExperimentOrch(swss::DBConnector *configDb, swss::DBConnector *stateDb);

private:
    struct CleanupStep
    {
        const char *stage;
        sai_status_t status;
    };

    struct Result
    {
        Result(const char *stage, sai_status_t status) : stage(stage), status(status) {}

        const char *stage;
        sai_status_t status;
        std::vector<CleanupStep> cleanupSteps;
    };

    enum class RoleAction { None, Insert, Delete, Invalid };
    enum class BindOrder { BeforeEntry, AfterEntry, Invalid };

    struct AclRule
    {
        std::array<int32_t, 2> actions{};
        std::array<sai_attribute_t, 7> entryAttrs{};
        uint32_t actionCount = 1;
        uint32_t entryAttrCount = 3;
    };

    static RoleAction parseRoleAction(const std::string &role);
    static AclRule makeAclRule(sai_object_id_t tamInt, int32_t matchProtocol, RoleAction role, bool tableRoleAction);

    static BindOrder parseBindOrder(const std::string &order);
    static bool parseSampleRate(const std::string &text, uint32_t &rate);

    using PortLookup = std::function<bool(const std::string &, swss::Port &)>;

    struct Graph
    {
        Result apply(const std::string &key, int32_t reportType, uint32_t deviceId, uint8_t protocol,
                     int32_t matchProtocol, bool extension, RoleAction role, bool tableRoleAction,
                     const swss::Port *bindPort, uint32_t sampleRate, BindOrder order,
                     const std::string *inPorts, const PortLookup &lookupPort, Result &cleanup);
        Result remove(const std::string &key, const swss::Port *currentPort);

        sai_object_id_t report = SAI_NULL_OBJECT_ID;
        sai_object_id_t sampler = SAI_NULL_OBJECT_ID;
        sai_object_id_t tamInt = SAI_NULL_OBJECT_ID;
        sai_object_id_t table = SAI_NULL_OBJECT_ID;
        sai_object_id_t entry = SAI_NULL_OBJECT_ID;
        sai_object_id_t port = SAI_NULL_OBJECT_ID;

    private:
        Result create(const std::string &key, int32_t reportType, uint32_t deviceId, uint8_t protocol,
                      int32_t matchProtocol, bool extension, RoleAction role, bool tableRoleAction,
                      uint32_t sampleRate, BindOrder order, std::vector<sai_object_id_t> &inPortOids);
        sai_status_t getSwitchIngressAcl(sai_attribute_t &attr) const;
        sai_status_t setIngressAcl(const sai_attribute_t &attr) const;

        sai_object_id_t originalIngress = SAI_NULL_OBJECT_ID;
        bool bound = false;
    };

    void doTask(Consumer &consumer) override;
    void publish(const std::string &key, const char *state, Result result,
                 const std::vector<swss::FieldValueTuple> &configStatus = {},
                 Result cleanup = {"none", SAI_STATUS_SUCCESS});

    swss::Table m_statusTable;
    std::string m_owner;
    Graph m_graph;
};
