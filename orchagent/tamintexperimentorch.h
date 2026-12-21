#pragma once

#include <array>

#include <sai.h>

#include "orch.h"

class TamIntExperimentOrch final : public Orch
{
public:
    TamIntExperimentOrch(swss::DBConnector *configDb, swss::DBConnector *stateDb);

private:
    struct Result
    {
        const char *stage;
        sai_status_t status;
    };

    enum class RoleAction { None, Insert, Delete, Invalid };

    struct AclRule
    {
        std::array<int32_t, 2> actions{};
        std::array<sai_attribute_t, 6> entryAttrs{};
        uint32_t actionCount = 1;
        uint32_t entryAttrCount = 3;
    };

    static RoleAction parseRoleAction(const std::string &role);
    static AclRule makeAclRule(sai_object_id_t tamInt, int32_t matchProtocol, RoleAction role, bool tableRoleAction);

    void doTask(Consumer &consumer) override;
    Result create(int32_t reportType, uint32_t deviceId, uint8_t protocol,
                  int32_t matchProtocol, bool extension, RoleAction role, bool tableRoleAction);
    Result remove();
    void publish(const std::string &key, const char *state, Result result,
                 const std::vector<swss::FieldValueTuple> &configStatus = {},
                 Result cleanup = {"none", SAI_STATUS_SUCCESS});

    swss::Table m_statusTable;
    std::string m_owner;
    sai_object_id_t m_report = SAI_NULL_OBJECT_ID;
    sai_object_id_t m_int = SAI_NULL_OBJECT_ID;
    sai_object_id_t m_table = SAI_NULL_OBJECT_ID;
    sai_object_id_t m_entry = SAI_NULL_OBJECT_ID;
    bool m_bound = false;
};
