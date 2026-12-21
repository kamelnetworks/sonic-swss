#pragma once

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

    void doTask(Consumer &consumer) override;
    Result create(int32_t reportType, uint32_t deviceId, uint8_t protocol, bool extension);
    Result remove();
    void publish(const std::string &key, const char *state, Result result,
                 Result cleanup = {"none", SAI_STATUS_SUCCESS});

    swss::Table m_statusTable;
    std::string m_owner;
    sai_object_id_t m_report = SAI_NULL_OBJECT_ID;
    sai_object_id_t m_int = SAI_NULL_OBJECT_ID;
    sai_object_id_t m_table = SAI_NULL_OBJECT_ID;
    sai_object_id_t m_entry = SAI_NULL_OBJECT_ID;
    bool m_bound = false;
};
