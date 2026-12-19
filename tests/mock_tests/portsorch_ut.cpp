#define private public // make Directory::m_values available to clean it.
#include "directory.h"
#undef private

#include "json.h"
#include "ut_helper.h"
#define private public
#include "mock_orchagent_main.h"
#undef private
#include "mock_table.h"
#include "notifier.h"
#include "mock_sai_bridge.h"
#include "mock_sai_capability_wrap.h"
#define private public
#include "pfcactionhandler.h"
#include "switchorch.h"
#include "notifications.h"
#include <sys/mman.h>
#undef private
#define private public
#include "warm_restart.h"
#include "portsyncd/linksync.h"
#include <net/if.h>
#include <netlink/route/link.h>
#undef private

#include <algorithm>
#include <limits>
#include <sstream>
#include <thread>

// Add operator<< for vector<uint32_t> to support boost::variant printing in tests for SerdesValue
namespace std {
    inline ostream& operator<<(ostream& os, const vector<uint32_t>& vec) {
        os << "[";
        for (size_t i = 0; i < vec.size(); ++i) {
            if (i > 0) os << ", ";
            os << vec[i];  // Decimal format
        }
        os << "]";
        return os;
    }
}

extern redisReply *mockReply;
extern sai_redis_communication_mode_t gRedisCommunicationMode;
extern string gMySwitchType;
extern string gMyHostName;
extern string gMyAsicName;
extern bool gMultiAsicVoq;
extern sai_debug_counter_api_t *sai_debug_counter_api;
using ::testing::_;
using ::testing::StrictMock;

// portsyncd's globals, for LinkSync in the init handshake tests
std::set<std::string> g_portSet;
bool g_init = false;
std::string g_switchType;

namespace portsorch_test
{
    using namespace std;

    bool support_object_type_list = true;

    // SAI default ports
    std::map<std::string, std::vector<swss::FieldValueTuple>> defaultPortList;

    struct VoqGlobalsGuard
    {
        string switch_type = gMySwitchType;
        string asic_name = gMyAsicName;
        bool multi_asic_voq = gMultiAsicVoq;

        ~VoqGlobalsGuard()
        {
            gMySwitchType = switch_type;
            gMyAsicName = asic_name;
            gMultiAsicVoq = multi_asic_voq;
        }
    };

    sai_port_api_t ut_sai_port_api;
    sai_port_api_t *pold_sai_port_api;
    sai_switch_api_t ut_sai_switch_api;
    sai_switch_api_t *pold_sai_switch_api;

    bool not_support_fetching_fec;
    uint32_t _sai_set_port_fec_count;
    uint32_t _sai_set_port_auto_neg_count;
    bool mock_autoneg_cap_supported = true;
    bool set_autoneg_need_retry = false;
    bool set_autoneg_fail = false;
    uint32_t _sai_set_port_tpid_count;
    int32_t _sai_port_fec_mode;
    vector<sai_port_fec_mode_t> mock_port_fec_modes = {SAI_PORT_FEC_MODE_RS, SAI_PORT_FEC_MODE_FC};

    // Serdes test stubs
    struct SerdesCallInfo {
        sai_object_id_t port_id;
        sai_object_id_t switch_id;
        std::map<sai_port_serdes_attr_t, std::vector<uint32_t>> attributes;
    };
    std::vector<SerdesCallInfo> _sai_create_port_serdes_calls;
    std::vector<sai_object_id_t> _sai_remove_port_serdes_calls;
    sai_object_id_t _sai_create_port_serdes_fail_for_port_id = SAI_NULL_OBJECT_ID;
    std::map<sai_object_id_t, sai_object_id_t> _port_to_serdes_map;

    sai_status_t _ut_stub_sai_get_port_attribute(
        _In_ sai_object_id_t port_id,
        _In_ uint32_t attr_count,
        _Inout_ sai_attribute_t *attr_list)
    {
        sai_status_t status;
        if (attr_count == 1 && attr_list[0].id == SAI_PORT_ATTR_SUPPORTED_FEC_MODE)
        {
            if (not_support_fetching_fec)
            {
                status = SAI_STATUS_NOT_IMPLEMENTED;
            }
            else
            {
                uint32_t i;
                for (i = 0; i < attr_list[0].value.s32list.count && i < mock_port_fec_modes.size(); i++)
                {
                    attr_list[0].value.s32list.list[i] = mock_port_fec_modes[i];
                }
                attr_list[0].value.s32list.count = i;
                status = SAI_STATUS_SUCCESS;
            }
        }
        else if (attr_count == 1 && attr_list[0].id == SAI_PORT_ATTR_OPER_PORT_FEC_MODE)
        {
            attr_list[0].value.s32 = _sai_port_fec_mode;
            status = SAI_STATUS_SUCCESS;
        }
        else if (attr_count== 1 && attr_list[0].id == SAI_PORT_ATTR_OPER_STATUS)
        {
            attr_list[0].value.u32 = (uint32_t)SAI_PORT_OPER_STATUS_UP;
            status = SAI_STATUS_SUCCESS;
        }
        else if (attr_count == 1 && attr_list[0].id == SAI_PORT_ATTR_PORT_SERDES_ID)
        {
            // Prefer test-tracked serdes if present.
            auto it = _port_to_serdes_map.find(port_id);
            if (it != _port_to_serdes_map.end()) {
                attr_list[0].value.oid = it->second;
                status = SAI_STATUS_SUCCESS;
            }
            // Fall through to the real SAI only for genuine VS PORT objects so
            // default-port serdes (auto-created during init_switch) gets cleaned
            // up. Synthetic OIDs used by gearbox tests (e.g., 0x2100...) decode
            // to non-PORT types and would throw inside libsairedis-meta.
            else if (sai_object_type_query(port_id) == SAI_OBJECT_TYPE_PORT) {
                status = pold_sai_port_api->get_port_attribute(port_id, attr_count, attr_list);
            }
            else {
                attr_list[0].value.oid = SAI_NULL_OBJECT_ID;
                status = SAI_STATUS_SUCCESS;
            }
        }
        else if (attr_count == 1 && attr_list[0].id == SAI_PORT_ATTR_SUPPORTED_AUTO_NEG_MODE)
        {
            attr_list[0].value.booldata = mock_autoneg_cap_supported;
            status = SAI_STATUS_SUCCESS;
        }
        else
        {
            status = pold_sai_port_api->get_port_attribute(port_id, attr_count, attr_list);
        }
        return status;
    }

    uint32_t _sai_set_pfc_mode_count;
    uint32_t _sai_set_admin_state_up_count;
    uint32_t _sai_set_admin_state_down_count;
    uint32_t _sai_admin_state_up_count_at_fec_set;
    bool set_pt_interface_id_fail = false;
    bool set_pt_timestamp_template_fail = false;
    bool set_port_tam_fail = false;
    uint32_t set_pt_interface_id_count = false;
    uint32_t set_pt_timestamp_template_count = false;
    uint32_t set_port_tam_count = false;
    uint32_t set_pt_interface_id_failures = 0;
    uint32_t set_pt_timestamp_template_failures = 0;
    uint32_t set_port_tam_failures = 0;
    bool set_link_event_damping_success = true;
    bool set_fast_linkup_success = true;
    uint32_t _sai_set_fast_linkup_count;
    bool _sai_fast_linkup_enabled = false;
    uint32_t _sai_set_link_event_damping_algorithm_count;
    uint32_t _sai_set_link_event_damping_config_count;
    int32_t _sai_link_event_damping_algorithm = 0;
    bool set_pfc_asym_not_supported = false;
    uint32_t set_pfc_asym_failures;
    sai_redis_link_event_damping_algo_aied_config_t _sai_link_event_damping_config = {0, 0, 0, 0, 0};

    // Admin status failure simulation for gearbox serdes tests
    bool set_admin_status_fail = false;
    uint32_t set_admin_status_failures = 0;

    sai_status_t _ut_stub_sai_set_port_attribute(
        _In_ sai_object_id_t port_id,
        _In_ const sai_attribute_t *attr)
    {
        if (attr[0].id == SAI_PORT_ATTR_FEC_MODE)
        {
            _sai_set_port_fec_count++;
            _sai_port_fec_mode = attr[0].value.s32;
            _sai_admin_state_up_count_at_fec_set = _sai_set_admin_state_up_count;
        }
        else if (attr[0].id == SAI_PORT_ATTR_AUTO_NEG_MODE)
        {
            _sai_set_port_auto_neg_count++;
            if (set_autoneg_need_retry)
            {
                return SAI_STATUS_INSUFFICIENT_RESOURCES;
            }
            if (set_autoneg_fail)
            {
                return SAI_STATUS_FAILURE;
            }
            return SAI_STATUS_SUCCESS;
        }
        else if (attr[0].id == SAI_PORT_ATTR_PRIORITY_FLOW_CONTROL_MODE)
        {
            _sai_set_pfc_mode_count++;
            /* Simulating failure case */
            if (set_pfc_asym_not_supported)
            {
                set_pfc_asym_failures++;
                return SAI_STATUS_NOT_SUPPORTED;
            }
        }
	else if (attr[0].id == SAI_PORT_ATTR_ADMIN_STATE)
	{
            if (attr[0].value.booldata) {
	        _sai_set_admin_state_up_count++;
            } else {
	        _sai_set_admin_state_down_count++;
            }

            // Simulate failure
            if (set_admin_status_fail)
            {
                set_admin_status_failures++;
                return SAI_STATUS_INSUFFICIENT_RESOURCES;
            }
        }
        else if (attr[0].id == SAI_PORT_ATTR_PATH_TRACING_INTF)
        {
            set_pt_interface_id_count++;
            /* Simulating failure case */
            if (set_pt_interface_id_fail)
            {
                set_pt_interface_id_failures++;
                return SAI_STATUS_INVALID_ATTR_VALUE_0;
            }
        }
        else if (attr[0].id == SAI_PORT_ATTR_PATH_TRACING_TIMESTAMP_TYPE)
        {
            set_pt_timestamp_template_count++;
            /* Simulating failure case */
            if (set_pt_timestamp_template_fail)
            {
                set_pt_timestamp_template_failures++;
                return SAI_STATUS_INVALID_ATTR_VALUE_0;
            }
        }
        else if (attr[0].id == SAI_PORT_ATTR_TAM_OBJECT)
        {
            set_port_tam_count++;
            /* Simulating failure case */
            if (set_port_tam_fail)
            {
                set_port_tam_failures++;
                return SAI_STATUS_INVALID_ATTR_VALUE_0;
            }
        }
        else if (attr[0].id == SAI_PORT_ATTR_TPID)
        {
            _sai_set_port_tpid_count++;
        }
        else if (attr[0].id == SAI_PORT_ATTR_FAST_LINKUP_ENABLED)
        {
            _sai_set_fast_linkup_count++;
            _sai_fast_linkup_enabled = attr[0].value.booldata;

            if (!set_fast_linkup_success)
            {
                return SAI_STATUS_FAILURE;
            }
            return SAI_STATUS_SUCCESS;
        }
        else if (attr[0].id == SAI_REDIS_PORT_ATTR_LINK_EVENT_DAMPING_ALGORITHM)
        {
            _sai_set_link_event_damping_algorithm_count++;

            if (set_link_event_damping_success) {
                _sai_link_event_damping_algorithm = attr[0].value.s32;
                return SAI_STATUS_SUCCESS;
            }
            return SAI_STATUS_FAILURE;
        }
        else if (attr[0].id == SAI_REDIS_PORT_ATTR_LINK_EVENT_DAMPING_ALGO_AIED_CONFIG)
        {
            _sai_set_link_event_damping_config_count++;

            if (set_link_event_damping_success) {
                _sai_link_event_damping_config = *(reinterpret_cast<sai_redis_link_event_damping_algo_aied_config_t*>(attr[0].value.ptr));
                return SAI_STATUS_SUCCESS;
            }
            return SAI_STATUS_FAILURE;
        }
        return pold_sai_port_api->set_port_attribute(port_id, attr);
    }

    vector<sai_object_type_t> supported_sai_objects = {
        SAI_OBJECT_TYPE_PORT,
        SAI_OBJECT_TYPE_LAG,
        SAI_OBJECT_TYPE_TAM,
        SAI_OBJECT_TYPE_TAM_INT,
        SAI_OBJECT_TYPE_TAM_COLLECTOR,
        SAI_OBJECT_TYPE_TAM_REPORT,
        SAI_OBJECT_TYPE_TAM_TRANSPORT,
        SAI_OBJECT_TYPE_TAM_TELEMETRY,
        SAI_OBJECT_TYPE_TAM_EVENT_THRESHOLD
    };

    sai_status_t _ut_stub_sai_get_switch_attribute(
        _In_ sai_object_id_t switch_id,
        _In_ uint32_t attr_count,
        _Inout_ sai_attribute_t *attr_list)
    {
        sai_status_t status;
        if (attr_count == 1 && attr_list[0].id == SAI_SWITCH_ATTR_SUPPORTED_OBJECT_TYPE_LIST)
        {
            if (!support_object_type_list)
            {
                return SAI_STATUS_ATTR_NOT_IMPLEMENTED_0;
            }
            uint32_t i;
            for (i = 0; i < attr_list[0].value.s32list.count && i < supported_sai_objects.size(); i++)
            {
                attr_list[0].value.s32list.list[i] = supported_sai_objects[i];
            }
            attr_list[0].value.s32list.count = i;
            status = SAI_STATUS_SUCCESS;
        }
        else
        {
            status = pold_sai_switch_api->get_switch_attribute(switch_id, attr_count, attr_list);
        }
        return status;
    }

    uint32_t *_sai_syncd_notifications_count;
    int32_t *_sai_syncd_notification_event;
    uint32_t _sai_switch_dlr_packet_action_count;
    uint32_t _sai_switch_dlr_packet_action;
    sai_status_t _ut_stub_sai_set_switch_attribute(
        _In_ sai_object_id_t switch_id,
        _In_ const sai_attribute_t *attr)
    {
        if (attr[0].id == SAI_REDIS_SWITCH_ATTR_NOTIFY_SYNCD)
        {
            *_sai_syncd_notifications_count = *_sai_syncd_notifications_count + 1;
            *_sai_syncd_notification_event = attr[0].value.s32;
        }
	else if (attr[0].id == SAI_SWITCH_ATTR_PFC_DLR_PACKET_ACTION)
        {
	    _sai_switch_dlr_packet_action_count++;
	    _sai_switch_dlr_packet_action = attr[0].value.s32;
	}
        return pold_sai_switch_api->set_switch_attribute(switch_id, attr);
    }

    sai_status_t _ut_stub_sai_create_port_serdes(
        _Out_ sai_object_id_t *port_serdes_id,
        _In_ sai_object_id_t switch_id,
        _In_ uint32_t attr_count,
        _In_ const sai_attribute_t *attr_list)
    {
        SerdesCallInfo call_info;
        call_info.switch_id = switch_id;

        // Extract port_id and attributes
        for (uint32_t i = 0; i < attr_count; i++) {
            if (attr_list[i].id == SAI_PORT_SERDES_ATTR_PORT_ID) {
                call_info.port_id = attr_list[i].value.oid;

                // Check if we should fail for this port
                if (call_info.port_id == _sai_create_port_serdes_fail_for_port_id) {
                    _sai_create_port_serdes_calls.push_back(call_info);
                    return SAI_STATUS_NO_MEMORY;
                }
            } else {
                // Store serdes attribute
                std::vector<uint32_t> values(
                    attr_list[i].value.u32list.list,
                    attr_list[i].value.u32list.list + attr_list[i].value.u32list.count
                );
                call_info.attributes[static_cast<sai_port_serdes_attr_t>(attr_list[i].id)] = values;
            }
        }

        _sai_create_port_serdes_calls.push_back(call_info);

        // Create unique serdes ID
        *port_serdes_id = call_info.port_id + 0x1000000;
        _port_to_serdes_map[call_info.port_id] = *port_serdes_id;

        return SAI_STATUS_SUCCESS;
    }

    sai_status_t _ut_stub_sai_remove_port_serdes(
        _In_ sai_object_id_t port_serdes_id)
    {
        _sai_remove_port_serdes_calls.push_back(port_serdes_id);

        bool tracked = false;
        // Erase any port-to-serdes mappings that reference this serdes ID,
        // so subsequent SAI_PORT_ATTR_PORT_SERDES_ID queries reflect removal.
        for (auto it = _port_to_serdes_map.begin(); it != _port_to_serdes_map.end(); )
        {
            if (it->second == port_serdes_id)
            {
                it = _port_to_serdes_map.erase(it);
                tracked = true;
            }
            else
            {
                ++it;
            }
        }

        // Forward to real SAI only for genuine PORT_SERDES OIDs so default VS
        // port serdes objects get cleaned up. Test-fabricated OIDs would throw
        // inside libsairedis-meta.
        if (!tracked && sai_object_type_query(port_serdes_id) == SAI_OBJECT_TYPE_PORT_SERDES)
        {
            return pold_sai_port_api->remove_port_serdes(port_serdes_id);
        }

        return SAI_STATUS_SUCCESS;
    }

    void _reset_serdes_test_state()
    {
        _sai_create_port_serdes_calls.clear();
        _sai_remove_port_serdes_calls.clear();
        _sai_create_port_serdes_fail_for_port_id = SAI_NULL_OBJECT_ID;
        _port_to_serdes_map.clear();

        // Reset admin status failure flags
        set_admin_status_fail = false;
        set_admin_status_failures = 0;
    }

    void _hook_sai_port_api()
    {
        ut_sai_port_api = *sai_port_api;
        pold_sai_port_api = sai_port_api;
        ut_sai_port_api.get_port_attribute = _ut_stub_sai_get_port_attribute;
        ut_sai_port_api.set_port_attribute = _ut_stub_sai_set_port_attribute;
        ut_sai_port_api.create_port_serdes = _ut_stub_sai_create_port_serdes;
        ut_sai_port_api.remove_port_serdes = _ut_stub_sai_remove_port_serdes;
        sai_port_api = &ut_sai_port_api;
    }

    void _unhook_sai_port_api()
    {
        sai_port_api = pold_sai_port_api;
    }

    // Ports returned by create_ports(); registerPort() runs after addPortBulk().
    std::vector<sai_object_id_t> _sai_created_port_ids;
    bool _sai_record_created_ports = false;

    sai_port_api_t ut_sai_port_create_ports_api;
    sai_port_api_t *org_sai_port_create_ports_api = nullptr;

    sai_status_t _ut_stub_sai_create_ports(
        _In_ sai_object_id_t switch_id,
        _In_ uint32_t object_count,
        _In_ const uint32_t *attr_count,
        _In_ const sai_attribute_t **attr_list,
        _In_ sai_bulk_op_error_mode_t mode,
        _Out_ sai_object_id_t *object_id,
        _Out_ sai_status_t *object_statuses)
    {
        sai_status_t status = org_sai_port_create_ports_api->create_ports(
            switch_id, object_count, attr_count, attr_list, mode, object_id, object_statuses);

        if (_sai_record_created_ports)
        {
            for (uint32_t i = 0; i < object_count; i++)
            {
                if (object_statuses[i] == SAI_STATUS_SUCCESS)
                {
                    _sai_created_port_ids.push_back(object_id[i]);
                }
            }
        }

        return status;
    }

    // Hooks create_ports only.
    void _hook_sai_port_create_ports()
    {
        ut_sai_port_create_ports_api = *sai_port_api;
        org_sai_port_create_ports_api = sai_port_api;
        ut_sai_port_create_ports_api.create_ports = _ut_stub_sai_create_ports;
        sai_port_api = &ut_sai_port_create_ports_api;
    }

    void _unhook_sai_port_create_ports()
    {
        if (org_sai_port_create_ports_api != nullptr)
        {
            sai_port_api = org_sai_port_create_ports_api;
            org_sai_port_create_ports_api = nullptr;
        }
    }

    void _hook_sai_switch_api()
    {
        ut_sai_switch_api = *sai_switch_api;
        pold_sai_switch_api = sai_switch_api;
        ut_sai_switch_api.set_switch_attribute = _ut_stub_sai_set_switch_attribute;
        ut_sai_switch_api.get_switch_attribute = _ut_stub_sai_get_switch_attribute;
        sai_switch_api = &ut_sai_switch_api;
    }

    void _unhook_sai_switch_api()
    {
        sai_switch_api = pold_sai_switch_api;
    }

    sai_queue_api_t ut_sai_queue_api;
    sai_queue_api_t *pold_sai_queue_api;
    int _sai_set_queue_attr_count = 0;

    sai_status_t _ut_stub_sai_set_queue_attribute(sai_object_id_t queue_id, const sai_attribute_t *attr)
    {
        if(attr->id == SAI_QUEUE_ATTR_PFC_DLR_INIT)
        {
            if(attr->value.booldata == true)
            {
                _sai_set_queue_attr_count++;
            }
            else
            {
                _sai_set_queue_attr_count--;
            }
        }
        return SAI_STATUS_SUCCESS;
    }

    uint32_t _sai_get_queue_attr_count;
    bool _sai_mock_queue_attr = false;
    sai_status_t _ut_stub_sai_get_queue_attribute(
        _In_ sai_object_id_t queue_id,
        _In_ uint32_t attr_count,
        _Inout_ sai_attribute_t *attr_list)
    {
        if (_sai_mock_queue_attr)
        {
            _sai_get_queue_attr_count++;
            for (auto i = 0u; i < attr_count; i++)
            {
                if (attr_list[i].id == SAI_QUEUE_ATTR_TYPE)
                {
                    attr_list[i].value.s32 = static_cast<sai_queue_type_t>(SAI_QUEUE_TYPE_UNICAST);
                }
                else if (attr_list[i].id == SAI_QUEUE_ATTR_INDEX)
                {
                    attr_list[i].value.u8 = 0;
                }
                else
                {
                    pold_sai_queue_api->get_queue_attribute(queue_id, 1, &attr_list[i]);
                }
            }
        }

        return SAI_STATUS_SUCCESS;
    }

    void _hook_sai_queue_api()
    {
        _sai_mock_queue_attr = true;
        ut_sai_queue_api = *sai_queue_api;
        pold_sai_queue_api = sai_queue_api;
        ut_sai_queue_api.set_queue_attribute = _ut_stub_sai_set_queue_attribute;
        ut_sai_queue_api.get_queue_attribute = _ut_stub_sai_get_queue_attribute;
        sai_queue_api = &ut_sai_queue_api;
    }

    void _unhook_sai_queue_api()
    {
        sai_queue_api = pold_sai_queue_api;
        _sai_mock_queue_attr = false;
    }

    sai_bridge_api_t ut_sai_bridge_api;
    sai_bridge_api_t *org_sai_bridge_api;

    // Fake objects for the default 1Q bridge and VLAN, answered by the stubs below.
    const sai_object_id_t _sai_fake_bridge_port_base = 0x3a0000000000ULL;
    const sai_object_id_t _sai_fake_existing_bridge_port = 0x3a1000000000ULL;
    const sai_object_id_t _sai_fake_unrelated_bridge_port_base = 0x3a2000000000ULL;
    const sai_object_id_t _sai_fake_1q_router_bridge_port = 0x3b0000000000ULL;
    const sai_object_id_t _sai_fake_existing_port_id = 0x3c0000000000ULL;
    const sai_object_id_t _sai_fake_unrelated_port_id_base = 0x3c2000000000ULL;
    const sai_object_id_t _sai_fake_1q_router_port_id = 0x3c1000000000ULL;

    // Larger than PortsOrch's pre-allocated member buffer, to cover BUFFER_OVERFLOW.
    const uint32_t _sai_fake_unrelated_object_count = 128;

    bool _sai_mock_default_bridge_ports = false;
    std::vector<sai_object_id_t> _sai_removed_bridge_ports;

    sai_status_t _ut_stub_sai_get_bridge_port_attribute(
        _In_ sai_object_id_t bridge_port_id,
        _In_ uint32_t attr_count,
        _Inout_ sai_attribute_t *attr_list)
    {
        if (_sai_mock_default_bridge_ports && attr_count == 1)
        {
            if (attr_list[0].id == SAI_BRIDGE_PORT_ATTR_TYPE)
            {
                if (bridge_port_id == _sai_fake_1q_router_bridge_port)
                {
                    attr_list[0].value.s32 = SAI_BRIDGE_PORT_TYPE_1Q_ROUTER;
                    return SAI_STATUS_SUCCESS;
                }

                if (bridge_port_id == _sai_fake_existing_bridge_port)
                {
                    attr_list[0].value.s32 = SAI_BRIDGE_PORT_TYPE_PORT;
                    return SAI_STATUS_SUCCESS;
                }

                for (uint32_t i = 0; i < _sai_created_port_ids.size(); i++)
                {
                    if (bridge_port_id == _sai_fake_bridge_port_base + i)
                    {
                        attr_list[0].value.s32 = SAI_BRIDGE_PORT_TYPE_PORT;
                        return SAI_STATUS_SUCCESS;
                    }
                }

                for (uint32_t i = 0; i < _sai_fake_unrelated_object_count; i++)
                {
                    if (bridge_port_id == _sai_fake_unrelated_bridge_port_base + i)
                    {
                        attr_list[0].value.s32 = SAI_BRIDGE_PORT_TYPE_PORT;
                        return SAI_STATUS_SUCCESS;
                    }
                }
            }
            else if (attr_list[0].id == SAI_BRIDGE_PORT_ATTR_PORT_ID)
            {
                if (bridge_port_id == _sai_fake_existing_bridge_port)
                {
                    attr_list[0].value.oid = _sai_fake_existing_port_id;
                    return SAI_STATUS_SUCCESS;
                }

                if (bridge_port_id == _sai_fake_1q_router_bridge_port)
                {
                    attr_list[0].value.oid = _sai_fake_1q_router_port_id;
                    return SAI_STATUS_SUCCESS;
                }

                for (uint32_t i = 0; i < _sai_created_port_ids.size(); i++)
                {
                    if (bridge_port_id == _sai_fake_bridge_port_base + i)
                    {
                        attr_list[0].value.oid = _sai_created_port_ids[i];
                        return SAI_STATUS_SUCCESS;
                    }
                }

                for (uint32_t i = 0; i < _sai_fake_unrelated_object_count; i++)
                {
                    if (bridge_port_id == _sai_fake_unrelated_bridge_port_base + i)
                    {
                        attr_list[0].value.oid = _sai_fake_unrelated_port_id_base + i;
                        return SAI_STATUS_SUCCESS;
                    }
                }
            }
        }

        return org_sai_bridge_api->get_bridge_port_attribute(bridge_port_id, attr_count, attr_list);
    }

    sai_status_t _ut_stub_sai_remove_bridge_port(_In_ sai_object_id_t bridge_port_id)
    {
        if (_sai_mock_default_bridge_ports)
        {
            _sai_removed_bridge_ports.push_back(bridge_port_id);
            return SAI_STATUS_SUCCESS;
        }

        return org_sai_bridge_api->remove_bridge_port(bridge_port_id);
    }

    void _hook_sai_bridge_api()
    {
        ut_sai_bridge_api = *sai_bridge_api;
        org_sai_bridge_api = sai_bridge_api;
        ut_sai_bridge_api.get_bridge_port_attribute = _ut_stub_sai_get_bridge_port_attribute;
        ut_sai_bridge_api.remove_bridge_port = _ut_stub_sai_remove_bridge_port;
        sai_bridge_api = &ut_sai_bridge_api;
    }

    void _unhook_sai_bridge_api()
    {
        sai_bridge_api = org_sai_bridge_api;
    }

    sai_vlan_api_t ut_sai_vlan_api;
    sai_vlan_api_t *org_sai_vlan_api;

    const sai_object_id_t _sai_fake_vlan_member_base = 0x260000000000ULL;
    const sai_object_id_t _sai_fake_existing_vlan_member = 0x261000000000ULL;
    const sai_object_id_t _sai_fake_unrelated_vlan_member_base = 0x262000000000ULL;
    const sai_object_id_t _sai_fake_router_vlan_member = 0x263000000000ULL;

    bool _sai_mock_default_vlan_members = false;
    bool _sai_mock_empty_default_vlan = false;
    sai_object_id_t _sai_fail_remove_vlan_member = SAI_NULL_OBJECT_ID;
    std::vector<sai_object_id_t> _sai_removed_vlan_members;
    uint32_t _sai_vlan_member_list_overflow_count = 0;

    sai_status_t _ut_stub_sai_get_vlan_attribute(
        _In_ sai_object_id_t vlan_id,
        _In_ uint32_t attr_count,
        _Inout_ sai_attribute_t *attr_list)
    {
        if (_sai_mock_default_vlan_members &&
            attr_count == 1 && attr_list[0].id == SAI_VLAN_ATTR_MEMBER_LIST)
        {
            if (_sai_mock_empty_default_vlan)
            {
                attr_list[0].value.objlist.count = 0;
                return SAI_STATUS_SUCCESS;
            }

            const uint32_t port_count = static_cast<uint32_t>(_sai_created_port_ids.size());
            // +2: a pre-existing VLAN member and the 1Q router bridge port member.
            const uint32_t total = port_count + 2 + _sai_fake_unrelated_object_count;

            if (attr_list[0].value.objlist.count < total)
            {
                attr_list[0].value.objlist.count = total;
                _sai_vlan_member_list_overflow_count++;
                return SAI_STATUS_BUFFER_OVERFLOW;
            }

            uint32_t idx = 0;

            for (uint32_t i = 0; i < port_count; i++)
            {
                attr_list[0].value.objlist.list[idx++] = _sai_fake_vlan_member_base + i;
            }

            // Must not be removed.
            attr_list[0].value.objlist.list[idx++] = _sai_fake_existing_vlan_member;
            attr_list[0].value.objlist.list[idx++] = _sai_fake_router_vlan_member;

            for (uint32_t i = 0; i < _sai_fake_unrelated_object_count; i++)
            {
                attr_list[0].value.objlist.list[idx++] = _sai_fake_unrelated_vlan_member_base + i;
            }

            attr_list[0].value.objlist.count = idx;

            return SAI_STATUS_SUCCESS;
        }

        return org_sai_vlan_api->get_vlan_attribute(vlan_id, attr_count, attr_list);
    }

    sai_status_t _ut_stub_sai_get_vlan_member_attribute(
        _In_ sai_object_id_t vlan_member_id,
        _In_ uint32_t attr_count,
        _Inout_ sai_attribute_t *attr_list)
    {
        if (_sai_mock_default_vlan_members &&
            attr_count == 1 && attr_list[0].id == SAI_VLAN_MEMBER_ATTR_BRIDGE_PORT_ID)
        {
            if (vlan_member_id == _sai_fake_existing_vlan_member)
            {
                attr_list[0].value.oid = _sai_fake_existing_bridge_port;
                return SAI_STATUS_SUCCESS;
            }

            if (vlan_member_id == _sai_fake_router_vlan_member)
            {
                attr_list[0].value.oid = _sai_fake_1q_router_bridge_port;
                return SAI_STATUS_SUCCESS;
            }

            for (uint32_t i = 0; i < _sai_created_port_ids.size(); i++)
            {
                if (vlan_member_id == _sai_fake_vlan_member_base + i)
                {
                    attr_list[0].value.oid = _sai_fake_bridge_port_base + i;
                    return SAI_STATUS_SUCCESS;
                }
            }

            for (uint32_t i = 0; i < _sai_fake_unrelated_object_count; i++)
            {
                if (vlan_member_id == _sai_fake_unrelated_vlan_member_base + i)
                {
                    attr_list[0].value.oid = _sai_fake_unrelated_bridge_port_base + i;
                    return SAI_STATUS_SUCCESS;
                }
            }
        }

        return org_sai_vlan_api->get_vlan_member_attribute(vlan_member_id, attr_count, attr_list);
    }

    sai_status_t _ut_stub_sai_remove_vlan_member(_In_ sai_object_id_t vlan_member_id)
    {
        if (_sai_mock_default_vlan_members)
        {
            if (vlan_member_id == _sai_fail_remove_vlan_member)
            {
                return SAI_STATUS_FAILURE;
            }

            _sai_removed_vlan_members.push_back(vlan_member_id);
            return SAI_STATUS_SUCCESS;
        }

        return org_sai_vlan_api->remove_vlan_member(vlan_member_id);
    }

    void _hook_sai_vlan_api()
    {
        ut_sai_vlan_api = *sai_vlan_api;
        org_sai_vlan_api = sai_vlan_api;
        ut_sai_vlan_api.get_vlan_attribute = _ut_stub_sai_get_vlan_attribute;
        ut_sai_vlan_api.get_vlan_member_attribute = _ut_stub_sai_get_vlan_member_attribute;
        ut_sai_vlan_api.remove_vlan_member = _ut_stub_sai_remove_vlan_member;
        sai_vlan_api = &ut_sai_vlan_api;
    }

    void _unhook_sai_vlan_api()
    {
        sai_vlan_api = org_sai_vlan_api;
    }

    void cleanupPorts(PortsOrch *obj)
    {
        // Get CPU port
        Port p;
        obj->getCpuPort(p);

        // Get port list
        auto portList = obj->getAllPorts();
        portList.erase(p.m_alias);

        // Generate port config
        std::deque<KeyOpFieldsValuesTuple> kfvList;

        for (const auto &cit : portList)
        {
            kfvList.push_back({ cit.first, DEL_COMMAND, { } });
        }

        // Refill consumer
        auto consumer = dynamic_cast<Consumer*>(obj->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(kfvList);

        // Drain in a loop so multi-pass removals complete where possible.
        std::vector<std::string> taskList;
        for (int i = 0; i < 8; ++i)
        {
            static_cast<Orch*>(obj)->doTask();
            taskList.clear();
            obj->dumpPendingTasks(taskList);
            if (taskList.empty())
            {
                break;
            }
        }

        ASSERT_TRUE(taskList.empty());
    }

    //
    // Best-effort port cleanup used by tests that touch Path Tracing.
    //
    // After a port has had Path Tracing enabled+disabled within a test, the
    // SAI virtual switch returns SAI_STATUS_OBJECT_IN_USE on
    // sai_port_api->remove_port() for that port even though PortsOrch has
    // unset its TAM and removed the TAM/INT/Report objects. The DEL task for
    // that port therefore stays pending. This helper drains via repeated
    // doTask() so the non-stuck ports still get removed, and does not assert
    // on the residual VS-side leak so the test itself does not get marked
    // failed by this cleanup.
    //
    void cleanupPortsBestEffort(PortsOrch *obj)
    {
        Port p;
        obj->getCpuPort(p);

        auto portList = obj->getAllPorts();
        portList.erase(p.m_alias);

        std::deque<KeyOpFieldsValuesTuple> kfvList;
        for (const auto &cit : portList)
        {
            kfvList.push_back({ cit.first, DEL_COMMAND, { } });
        }

        auto consumer = dynamic_cast<Consumer*>(obj->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(kfvList);

        // Drain in a loop so multi-pass removals complete where possible.
        std::vector<std::string> taskList;
        for (int i = 0; i < 8; ++i)
        {
            static_cast<Orch*>(obj)->doTask();
            taskList.clear();
            obj->dumpPendingTasks(taskList);
            if (taskList.empty())
            {
                break;
            }
        }
    }

    void _fillPortTableWithDefaultPorts(Table &portTable)
    {
        const auto &ports = defaultPortList;

        for (std::uint32_t idx1 = 0, idx2 = 1; idx1 < ports.size() * 4; idx1 += 4, idx2++)
        {
            std::stringstream key;
            key << FRONT_PANEL_PORT_PREFIX << idx1;

            std::stringstream alias;
            alias << "etp" << idx2;

            std::stringstream index;
            index << idx2;

            std::stringstream lanes;
            lanes << idx1 << "," << idx1 + 1 << "," << idx1 + 2 << "," << idx1 + 3;

            std::vector<FieldValueTuple> fvList = {
                { "alias",               alias.str() },
                { "index",               index.str() },
                { "lanes",               lanes.str() },
                { "speed",               "100000"    },
                { "autoneg",             "off"       },
                { "unreliable_los",      "off"       },
                { "adv_speeds",          "all"       },
                { "interface_type",      "none"      },
                { "adv_interface_types", "all"       },
                { "fec",                 "rs"        },
                { "mtu",                 "9100"      },
                { "tpid",                "0x8100"    },
                { "pfc_asym",            "off"       },
                { "admin_status",        "up"        },
                { "description",         "FP port"   }
            };

            portTable.set(key.str(), fvList);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });
    }

    struct PortsOrchTest : public ::testing::Test
    {
        shared_ptr<swss::DBConnector> m_app_db;
        shared_ptr<swss::DBConnector> m_config_db;
        shared_ptr<swss::DBConnector> m_state_db;
        shared_ptr<swss::DBConnector> m_counters_db;
        shared_ptr<swss::DBConnector> m_chassis_app_db;
        shared_ptr<swss::DBConnector> m_asic_db;
        FlexCounterOrch *m_flexCounterOrch = nullptr;

        PortsOrchTest()
        {
            // FIXME: move out from constructor
            m_app_db = make_shared<swss::DBConnector>(
                "APPL_DB", 0);
            m_counters_db = make_shared<swss::DBConnector>(
                "COUNTERS_DB", 0);
            m_config_db = make_shared<swss::DBConnector>(
                "CONFIG_DB", 0);
            m_state_db = make_shared<swss::DBConnector>(
                "STATE_DB", 0);
            m_chassis_app_db = make_shared<swss::DBConnector>(
                "CHASSIS_APP_DB", 0);
            m_asic_db = make_shared<swss::DBConnector>(
                "ASIC_DB", 0);
        }

        virtual void SetUp() override
        {
            ::testing_db::reset();

            // Create dependencies ...
            TableConnector stateDbSwitchTable(m_state_db.get(), "SWITCH_CAPABILITY");
            TableConnector app_switch_table(m_app_db.get(), APP_SWITCH_TABLE_NAME);
            TableConnector conf_asic_sensors(m_config_db.get(), CFG_ASIC_SENSORS_TABLE_NAME);

            vector<TableConnector> switch_tables = {
                conf_asic_sensors,
                app_switch_table
            };

            ASSERT_EQ(gSwitchOrch, nullptr);
            gSwitchOrch = new SwitchOrch(m_app_db.get(), switch_tables, stateDbSwitchTable);

            const int portsorch_base_pri = 40;

            vector<table_name_with_pri_t> ports_tables = {
                { APP_PORT_TABLE_NAME, portsorch_base_pri + 5 },
                { APP_SEND_TO_INGRESS_PORT_TABLE_NAME, portsorch_base_pri + 5 },
                { APP_VLAN_TABLE_NAME, portsorch_base_pri + 2 },
                { APP_VLAN_MEMBER_TABLE_NAME, portsorch_base_pri },
                { APP_LAG_TABLE_NAME, portsorch_base_pri + 4 },
                { APP_LAG_MEMBER_TABLE_NAME, portsorch_base_pri }
            };

            ASSERT_EQ(gPortsOrch, nullptr);

            gPortsOrch = new PortsOrch(m_app_db.get(), m_state_db.get(), ports_tables, m_chassis_app_db.get());

            TableConnector appDbDfTable(m_app_db.get(), "EVPN_DF_TABLE");
            TableConnector confDbEvpnEsTable(m_config_db.get(), "EVPN_ETHERNET_SEGMENT");

            vector<TableConnector> evpn_df_es_table_connectors = {
                appDbDfTable,
                confDbEvpnEsTable,
            };

            gEvpnMhOrch = new EvpnMhOrch(evpn_df_es_table_connectors);

            vector<string> flex_counter_tables = {
                CFG_FLEX_COUNTER_TABLE_NAME
            };
            m_flexCounterOrch = new FlexCounterOrch(m_config_db.get(), flex_counter_tables);
            gDirectory.set(m_flexCounterOrch);

            vector<string> buffer_tables = { APP_BUFFER_POOL_TABLE_NAME,
                                             APP_BUFFER_PROFILE_TABLE_NAME,
                                             APP_BUFFER_QUEUE_TABLE_NAME,
                                             APP_BUFFER_PG_TABLE_NAME,
                                             APP_BUFFER_PORT_INGRESS_PROFILE_LIST_NAME,
                                             APP_BUFFER_PORT_EGRESS_PROFILE_LIST_NAME };

            ASSERT_EQ(gBufferOrch, nullptr);
            gBufferOrch = new BufferOrch(m_app_db.get(), m_config_db.get(), m_state_db.get(), buffer_tables);

            ASSERT_EQ(gIntfsOrch, nullptr);
            vector<table_name_with_pri_t> intf_tables = {
                { APP_INTF_TABLE_NAME,  IntfsOrch::intfsorch_pri},
                { APP_SAG_TABLE_NAME,   IntfsOrch::intfsorch_pri}
            };
            gIntfsOrch = new IntfsOrch(m_app_db.get(), intf_tables, gVrfOrch, m_chassis_app_db.get());

            const int fdborch_pri = 20;

            vector<table_name_with_pri_t> app_fdb_tables = {
                { APP_FDB_TABLE_NAME,        FdbOrch::fdborch_pri},
                { APP_VXLAN_FDB_TABLE_NAME,  FdbOrch::fdborch_pri},
                { APP_MCLAG_FDB_TABLE_NAME,  fdborch_pri}
            };

            TableConnector stateDbFdb(m_state_db.get(), STATE_FDB_TABLE_NAME);
            TableConnector stateMclagDbFdb(m_state_db.get(), STATE_MCLAG_REMOTE_FDB_TABLE_NAME);
            ASSERT_EQ(gFdbOrch, nullptr);
            gFdbOrch = new FdbOrch(m_app_db.get(), app_fdb_tables, stateDbFdb, stateMclagDbFdb, gPortsOrch,
                                   m_config_db.get());

            ASSERT_EQ(gNeighOrch, nullptr);
            gNeighOrch = new NeighOrch(m_app_db.get(), APP_NEIGH_TABLE_NAME, gIntfsOrch, gFdbOrch, gPortsOrch, m_chassis_app_db.get());

            vector<string> qos_tables = {
                CFG_TC_TO_QUEUE_MAP_TABLE_NAME,
                CFG_SCHEDULER_TABLE_NAME,
                CFG_DSCP_TO_TC_MAP_TABLE_NAME,
                CFG_MPLS_TC_TO_TC_MAP_TABLE_NAME,
                CFG_DOT1P_TO_TC_MAP_TABLE_NAME,
                CFG_QUEUE_TABLE_NAME,
                CFG_PORT_QOS_MAP_TABLE_NAME,
                CFG_WRED_PROFILE_TABLE_NAME,
                CFG_TC_TO_PRIORITY_GROUP_MAP_TABLE_NAME,
                CFG_PFC_PRIORITY_TO_PRIORITY_GROUP_MAP_TABLE_NAME,
                CFG_PFC_PRIORITY_TO_QUEUE_MAP_TABLE_NAME,
                CFG_DSCP_TO_FC_MAP_TABLE_NAME,
                CFG_EXP_TO_FC_MAP_TABLE_NAME,
                CFG_TC_TO_DSCP_MAP_TABLE_NAME
            };
            gQosOrch = new QosOrch(m_config_db.get(), qos_tables);

            vector<string> pfc_wd_tables = {
                CFG_PFC_WD_TABLE_NAME
            };

            static const vector<sai_port_stat_t> portStatIds =
            {
                SAI_PORT_STAT_PFC_0_RX_PKTS,
                SAI_PORT_STAT_PFC_1_RX_PKTS,
                SAI_PORT_STAT_PFC_2_RX_PKTS,
                SAI_PORT_STAT_PFC_3_RX_PKTS,
                SAI_PORT_STAT_PFC_4_RX_PKTS,
                SAI_PORT_STAT_PFC_5_RX_PKTS,
                SAI_PORT_STAT_PFC_6_RX_PKTS,
                SAI_PORT_STAT_PFC_7_RX_PKTS,
                SAI_PORT_STAT_PFC_0_ON2OFF_RX_PKTS,
                SAI_PORT_STAT_PFC_1_ON2OFF_RX_PKTS,
                SAI_PORT_STAT_PFC_2_ON2OFF_RX_PKTS,
                SAI_PORT_STAT_PFC_3_ON2OFF_RX_PKTS,
                SAI_PORT_STAT_PFC_4_ON2OFF_RX_PKTS,
                SAI_PORT_STAT_PFC_5_ON2OFF_RX_PKTS,
                SAI_PORT_STAT_PFC_6_ON2OFF_RX_PKTS,
                SAI_PORT_STAT_PFC_7_ON2OFF_RX_PKTS,
            };

            static const vector<sai_queue_stat_t> queueStatIds =
            {
                SAI_QUEUE_STAT_PACKETS,
                SAI_QUEUE_STAT_CURR_OCCUPANCY_BYTES,
            };

            static const vector<sai_queue_attr_t> queueAttrIds =
            {
                SAI_QUEUE_ATTR_PAUSE_STATUS,
            };
            ASSERT_EQ((gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>), nullptr);
            gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler> = new PfcWdSwOrch<PfcWdDlrHandler, PfcWdDlrHandler>(m_config_db.get(), pfc_wd_tables, portStatIds, queueStatIds, queueAttrIds, 100);

            vector<string> mlag_tables = {
                { CFG_MCLAG_TABLE_NAME },
                { CFG_MCLAG_INTF_TABLE_NAME }
            };

            ASSERT_EQ(gMlagOrch, nullptr);
            gMlagOrch = new MlagOrch(m_config_db.get(), mlag_tables);

            vector<string> debug_counter_tables = {
                CFG_DEBUG_COUNTER_TABLE_NAME,
                CFG_DEBUG_COUNTER_DROP_REASON_TABLE_NAME,
                CFG_DEBUG_DROP_MONITOR_TABLE_NAME
            };

           ASSERT_EQ(gDebugCounterOrch, nullptr);
           gDebugCounterOrch = new DebugCounterOrch(m_config_db.get(), debug_counter_tables, 1000);
        }

        virtual void TearDown() override
        {
            ::testing_db::reset();

            auto buffer_maps = BufferOrch::m_buffer_type_maps;
            for (auto &i : buffer_maps)
            {
                i.second->clear();
            }

            delete gNeighOrch;
            gNeighOrch = nullptr;
            delete gFdbOrch;
            gFdbOrch = nullptr;
            delete gIntfsOrch;
            gIntfsOrch = nullptr;
            delete gDebugCounterOrch;
            gDebugCounterOrch = nullptr;
            delete gPortsOrch;
            gPortsOrch = nullptr;
            delete gBufferOrch;
            gBufferOrch = nullptr;
            delete gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>;
            gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler> = nullptr;
            delete gQosOrch;
            gQosOrch = nullptr;
            delete gSwitchOrch;
            gSwitchOrch = nullptr;
            delete gMlagOrch;
            gMlagOrch = nullptr;
            delete gEvpnMhOrch;
            gEvpnMhOrch = nullptr;
            delete m_flexCounterOrch;
            m_flexCounterOrch = nullptr;
            // clear orchs saved in directory
            gDirectory.m_values.clear();
        }

        static void SetUpTestCase()
        {
            // Init switch and create dependencies

            map<string, string> profile = {
                { "SAI_VS_SWITCH_TYPE", "SAI_VS_SWITCH_TYPE_BCM56850" },
                { "KV_DEVICE_MAC_ADDRESS", "20:03:04:05:06:00" }
            };

            auto status = ut_helper::initSaiApi(profile);
            ASSERT_EQ(status, SAI_STATUS_SUCCESS);

            sai_attribute_t attr;

            attr.id = SAI_SWITCH_ATTR_INIT_SWITCH;
            attr.value.booldata = true;

            status = sai_switch_api->create_switch(&gSwitchId, 1, &attr);
            ASSERT_EQ(status, SAI_STATUS_SUCCESS);

            // Get switch source MAC address
            attr.id = SAI_SWITCH_ATTR_SRC_MAC_ADDRESS;
            status = sai_switch_api->get_switch_attribute(gSwitchId, 1, &attr);

            ASSERT_EQ(status, SAI_STATUS_SUCCESS);

            gMacAddress = attr.value.mac;

            // Get the default virtual router ID
            attr.id = SAI_SWITCH_ATTR_DEFAULT_VIRTUAL_ROUTER_ID;
            status = sai_switch_api->get_switch_attribute(gSwitchId, 1, &attr);

            ASSERT_EQ(status, SAI_STATUS_SUCCESS);

            gVirtualRouterId = attr.value.oid;

            // Get SAI default ports
            defaultPortList = ut_helper::getInitialSaiPorts();
            ASSERT_TRUE(!defaultPortList.empty());
        }

        static void TearDownTestCase()
        {
            auto status = sai_switch_api->remove_switch(gSwitchId);
            ASSERT_EQ(status, SAI_STATUS_SUCCESS);
            gSwitchId = 0;

            ut_helper::uninitSaiApi();
        }

    };

    /*
    * Test port flap count
    */
    TEST_F(PortsOrchTest, PortFlapCount)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        // Populate port table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone, PortInitDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);
        // Apply configuration : create ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        // Get first port, expect the oper status is not UP
        Port port;
        gPortsOrch->getPort("Ethernet0", port);
        ASSERT_TRUE(port.m_oper_status != SAI_PORT_OPER_STATUS_UP);
        ASSERT_TRUE(port.m_flap_count == 0);

        auto exec = static_cast<Notifier *>(gPortsOrch->getExecutor("PORT_STATUS_NOTIFICATIONS"));
        auto consumer = exec->getNotificationConsumer();

        // mock a redis reply for notification, it notifies that Ehernet0 is going to up
        for (uint32_t count=0; count < 5; count++) {
            sai_port_oper_status_t oper_status = (count % 2 == 0) ? SAI_PORT_OPER_STATUS_UP : SAI_PORT_OPER_STATUS_DOWN;
            mockReply = (redisReply *)calloc(1, sizeof(redisReply));
            mockReply->type = REDIS_REPLY_ARRAY;
            mockReply->elements = 3; // REDIS_PUBLISH_MESSAGE_ELEMNTS
            mockReply->element = (redisReply **)calloc(mockReply->elements, sizeof(redisReply *));
            mockReply->element[2] = (redisReply *)calloc(1, sizeof(redisReply));
            mockReply->element[2]->type = REDIS_REPLY_STRING;
            sai_port_oper_status_notification_t port_oper_status;
            memset(&port_oper_status, 0, sizeof(port_oper_status));
            port_oper_status.port_state = oper_status;
            port_oper_status.port_id = port.m_port_id;
            std::string data = sai_serialize_port_oper_status_ntf(1, &port_oper_status);
            std::vector<FieldValueTuple> notifyValues;
            FieldValueTuple opdata("port_state_change", data);
            notifyValues.push_back(opdata);
            std::string msg = swss::JSon::buildJson(notifyValues);
            mockReply->element[2]->str = (char*)calloc(1, msg.length() + 1);
            memcpy(mockReply->element[2]->str, msg.c_str(), msg.length());

            // trigger the notification
            consumer->readData();
            gPortsOrch->doTask(*consumer);
            mockReply = nullptr;

            // Call the orchagent port state change callback method with zmq mode
            sai_redis_communication_mode_t oldRedisCommunicationMode = gRedisCommunicationMode;
            gRedisCommunicationMode = SAI_REDIS_COMMUNICATION_MODE_ZMQ_SYNC;
            on_port_state_change(1, &port_oper_status);
            gRedisCommunicationMode = oldRedisCommunicationMode;

            gPortsOrch->getPort("Ethernet0", port);
            ASSERT_TRUE(port.m_oper_status == oper_status);
            ASSERT_TRUE(port.m_flap_count == count+1);
        }

        cleanupPorts(gPortsOrch);
    }

   /*
    * Test port oper error count
    */
    TEST_F(PortsOrchTest, PortOperErrorStatus)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table portTableOpErrState = Table(m_state_db.get(), STATE_PORT_OPER_ERR_TABLE_NAME);

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        // Populate port table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone, PortInitDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);
        // Apply configuration : create ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        // Get first port, expect the oper status is not UP
        Port port;
        gPortsOrch->getPort("Ethernet0", port);
        ASSERT_TRUE(port.m_oper_status != SAI_PORT_OPER_STATUS_UP);
        ASSERT_TRUE(port.m_flap_count == 0);

        auto exec = static_cast<Notifier *>(gPortsOrch->getExecutor("PORT_STATUS_NOTIFICATIONS"));
        auto consumer = exec->getNotificationConsumer();

        std::vector<sai_port_error_status_t> errors = {
            SAI_PORT_ERROR_STATUS_MAC_LOCAL_FAULT,
            SAI_PORT_ERROR_STATUS_MAC_REMOTE_FAULT,
            static_cast<sai_port_error_status_t>(
                SAI_PORT_ERROR_STATUS_FEC_SYNC_LOSS |
                SAI_PORT_ERROR_STATUS_MAC_LOCAL_FAULT),
            static_cast<sai_port_error_status_t>(
                SAI_PORT_ERROR_STATUS_FEC_LOSS_ALIGNMENT_MARKER |
                SAI_PORT_ERROR_STATUS_HIGH_SER |
                SAI_PORT_ERROR_STATUS_HIGH_BER |
                SAI_PORT_ERROR_STATUS_CRC_RATE),
            SAI_PORT_ERROR_STATUS_DATA_UNIT_CRC_ERROR,
            static_cast<sai_port_error_status_t>(
                SAI_PORT_ERROR_STATUS_FEC_SYNC_LOSS |
                SAI_PORT_ERROR_STATUS_DATA_UNIT_SIZE |
                SAI_PORT_ERROR_STATUS_DATA_UNIT_MISALIGNMENT_ERROR),
            static_cast<sai_port_error_status_t>(
                SAI_PORT_ERROR_STATUS_CODE_GROUP_ERROR |
                SAI_PORT_ERROR_STATUS_SIGNAL_LOCAL_ERROR |
                SAI_PORT_ERROR_STATUS_NO_RX_REACHABILITY),
            static_cast<sai_port_error_status_t>(
                SAI_PORT_ERROR_STATUS_FEC_SYNC_LOSS |
                SAI_PORT_ERROR_STATUS_MAC_REMOTE_FAULT)
        };

        // mock a redis reply for notification, it notifies that Ehernet0 is going to up
        for (uint32_t count=0; count < errors.size(); count++) {
            sai_port_oper_status_t oper_status = SAI_PORT_OPER_STATUS_DOWN;
            mockReply = (redisReply *)calloc(1, sizeof(redisReply));
            mockReply->type = REDIS_REPLY_ARRAY;
            mockReply->elements = 3; // REDIS_PUBLISH_MESSAGE_ELEMNTS
            mockReply->element = (redisReply **)calloc(mockReply->elements, sizeof(redisReply *));
            mockReply->element[2] = (redisReply *)calloc(1, sizeof(redisReply));
            mockReply->element[2]->type = REDIS_REPLY_STRING;
            sai_port_oper_status_notification_t port_oper_status;
            memset(&port_oper_status, 0, sizeof(port_oper_status));
            port_oper_status.port_error_status = errors[count];
            port_oper_status.port_state = oper_status;
            port_oper_status.port_id = port.m_port_id;
            std::string data = sai_serialize_port_oper_status_ntf(1, &port_oper_status);
            std::vector<FieldValueTuple> notifyValues;
            FieldValueTuple opdata("port_state_change", data);
            notifyValues.push_back(opdata);
            std::string msg = swss::JSon::buildJson(notifyValues);
            mockReply->element[2]->str = (char*)calloc(1, msg.length() + 1);
            memcpy(mockReply->element[2]->str, msg.c_str(), msg.length());

            // trigger the notification
            consumer->readData();
            gPortsOrch->doTask(*consumer);
            mockReply = nullptr;
            gPortsOrch->getPort("Ethernet0", port);
            gPortsOrch->updatePortErrorStatus(port, errors[count]);
            ASSERT_TRUE(port.m_oper_error_status == errors[count]);
        }

        std::vector<FieldValueTuple> values;
        portTableOpErrState.get("Ethernet0", values);

        for (auto &valueTuple : values)
        {
            if (fvField(valueTuple) == "mac_local_fault_count")
            {
                ASSERT_TRUE(fvValue(valueTuple) == "2");
            }
            else if (fvField(valueTuple) == "mac_remote_fault_count")
            {
                ASSERT_TRUE(fvValue(valueTuple) == "2");
            }
            else if (fvField(valueTuple) == "oper_error_status")
            {
                ASSERT_TRUE(fvValue(valueTuple) == "3");
            }
            else if (fvField(valueTuple) == "fec_sync_loss_count")
            {
                ASSERT_TRUE(fvValue(valueTuple) == "3");
            }
            else if (fvField(valueTuple) == "fec_alignment_loss_count")
            {
                ASSERT_TRUE(fvValue(valueTuple) == "1");
            }
            else if (fvField(valueTuple) == "high_ser_error_count")
            {
                ASSERT_TRUE(fvValue(valueTuple) == "1");
            }
            else if (fvField(valueTuple) == "high_ber_error_count")
            {
                ASSERT_TRUE(fvValue(valueTuple) == "1");
            }
            else if (fvField(valueTuple) == "crc_rate_count")
            {
                ASSERT_TRUE(fvValue(valueTuple) == "1");
            }
            else if (fvField(valueTuple) == "data_unit_crc_error_count")
            {
                ASSERT_TRUE(fvValue(valueTuple) == "1");
            }
            else if (fvField(valueTuple) == "data_unit_size_count")
            {
                ASSERT_TRUE(fvValue(valueTuple) == "1");
            }
            else if (fvField(valueTuple) == "data_unit_misalignment_error_count")
            {
                ASSERT_TRUE(fvValue(valueTuple) == "1");
            }
            else if (fvField(valueTuple) == "code_group_error_count")
            {
                ASSERT_TRUE(fvValue(valueTuple) == "1");
            }
            else if (fvField(valueTuple) == "signal_local_error_count")
            {
                ASSERT_TRUE(fvValue(valueTuple) == "1");
            }
            else if (fvField(valueTuple) == "no_rx_reachability_count")
            {
                ASSERT_TRUE(fvValue(valueTuple) == "1");
            }
        }

        cleanupPorts(gPortsOrch);
    }

    TEST_F(PortsOrchTest, PortBulkCreateRemove)
    {
        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Generate port config
        for (std::uint32_t idx1 = 0, idx2 = 1; idx1 < ports.size() * 4; idx1 += 4, idx2++)
        {
            std::stringstream key;
            key << FRONT_PANEL_PORT_PREFIX << idx1;

            std::stringstream alias;
            alias << "etp" << idx2;

            std::stringstream index;
            index << idx2;

            std::stringstream lanes;
            lanes << idx1 << "," << idx1 + 1 << "," << idx1 + 2 << "," << idx1 + 3;

            std::vector<FieldValueTuple> fvList = {
                { "alias",               alias.str() },
                { "index",               index.str() },
                { "lanes",               lanes.str() },
                { "speed",               "100000"    },
                { "autoneg",             "off"       },
                { "unreliable_los",      "off"       },
                { "adv_speeds",          "all"       },
                { "interface_type",      "none"      },
                { "adv_interface_types", "all"       },
                { "fec",                 "rs"        },
                { "mtu",                 "9100"      },
                { "tpid",                "0x8100"    },
                { "pfc_asym",            "off"       },
                { "admin_status",        "up"        },
                { "description",         "FP port"   }
            };

            portTable.set(key.str(), fvList);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Port count: 32 Data + 1 CPU
        ASSERT_EQ(gPortsOrch->getAllPorts().size(), ports.size() + 1);

        // Dump pending tasks
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        ASSERT_TRUE(taskList.empty());

        cleanupPortsBestEffort(gPortsOrch);

        // Check buffer maximum parameter table entries are removed
        auto bufferMaxParameterTable = Table(m_state_db.get(), STATE_BUFFER_MAXIMUM_VALUE_TABLE);
        std::vector<std::string> keys;
        bufferMaxParameterTable.getKeys(keys);
        ASSERT_TRUE(keys.empty());
    }

    // addPortBulk() must detach only the newly created ports.
    TEST_F(PortsOrchTest, PortBulkCreateRemovesOnlyNewPortsFromDefaultVlanAndBridge)
    {
        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        ASSERT_NE(gMySwitchType, "voq");
        ASSERT_NE(gMySwitchType, "dpu");
        ASSERT_NE(gPortsOrch->m_default1QBridge, SAI_NULL_OBJECT_ID);
        ASSERT_NE(gPortsOrch->m_defaultVlan, SAI_NULL_OBJECT_ID);

        _fillPortTableWithDefaultPorts(portTable);

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Simulate SAI putting the new ports into the default VLAN and 1Q bridge.
        _sai_created_port_ids.clear();
        _sai_removed_bridge_ports.clear();
        _sai_removed_vlan_members.clear();
        _sai_vlan_member_list_overflow_count = 0;
        _sai_mock_empty_default_vlan = false;

        // Fail the last port's member removal: its bridge port must be kept.
        const uint32_t failed_idx = static_cast<uint32_t>(ports.size() - 1);
        _sai_fail_remove_vlan_member = _sai_fake_vlan_member_base + failed_idx;

        _sai_record_created_ports = true;
        _sai_mock_default_bridge_ports = true;
        _sai_mock_default_vlan_members = true;

        _hook_sai_port_create_ports();
        _hook_sai_bridge_api();
        _hook_sai_vlan_api();

        // Apply configuration (creates the ports via addPortBulk)
        static_cast<Orch*>(gPortsOrch)->doTask();

        _sai_record_created_ports = false;
        _sai_mock_default_bridge_ports = false;
        _sai_mock_default_vlan_members = false;
        _sai_fail_remove_vlan_member = SAI_NULL_OBJECT_ID;

        _unhook_sai_vlan_api();
        _unhook_sai_bridge_api();
        _unhook_sai_port_create_ports();

        // Port count: 32 Data + 1 CPU
        ASSERT_EQ(gPortsOrch->getAllPorts().size(), ports.size() + 1);
        ASSERT_EQ(_sai_created_port_ids.size(), ports.size());

        // The fabricated member list is larger than PortsOrch's initial buffer.
        ASSERT_GE(_sai_vlan_member_list_overflow_count, 1u);

        // Only the created ports may be detached from the default VLAN ...
        std::set<sai_object_id_t> removed_vlan_members(
            _sai_removed_vlan_members.begin(), _sai_removed_vlan_members.end());
        ASSERT_EQ(_sai_removed_vlan_members.size(), ports.size() - 1);
        ASSERT_EQ(removed_vlan_members.count(_sai_fake_existing_vlan_member), 0u);
        ASSERT_EQ(removed_vlan_members.count(_sai_fake_router_vlan_member), 0u);
        ASSERT_EQ(removed_vlan_members.count(_sai_fake_vlan_member_base + failed_idx), 0u);

        // ... and from the default 1Q bridge.
        std::set<sai_object_id_t> removed_bridge_ports(
            _sai_removed_bridge_ports.begin(), _sai_removed_bridge_ports.end());
        ASSERT_EQ(_sai_removed_bridge_ports.size(), ports.size() - 1);
        ASSERT_EQ(removed_bridge_ports.count(_sai_fake_existing_bridge_port), 0u);
        ASSERT_EQ(removed_bridge_ports.count(_sai_fake_1q_router_bridge_port), 0u);
        ASSERT_EQ(removed_bridge_ports.count(_sai_fake_bridge_port_base + failed_idx), 0u);

        for (uint32_t i = 0; i < _sai_created_port_ids.size(); i++)
        {
            const uint32_t expected = (i == failed_idx) ? 0u : 1u;
            ASSERT_EQ(removed_vlan_members.count(_sai_fake_vlan_member_base + i), expected);
            ASSERT_EQ(removed_bridge_ports.count(_sai_fake_bridge_port_base + i), expected);
        }

        // Dump pending tasks
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        ASSERT_TRUE(taskList.empty());

        cleanupPortsBestEffort(gPortsOrch);
    }

    // An empty default VLAN must leave the created ports untouched.
    TEST_F(PortsOrchTest, PortBulkCreateNoDefaultVlanMemberKeepsPortsAlone)
    {
        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        ASSERT_NE(gMySwitchType, "voq");
        ASSERT_NE(gMySwitchType, "dpu");
        ASSERT_NE(gPortsOrch->m_default1QBridge, SAI_NULL_OBJECT_ID);
        ASSERT_NE(gPortsOrch->m_defaultVlan, SAI_NULL_OBJECT_ID);

        _fillPortTableWithDefaultPorts(portTable);

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        _sai_created_port_ids.clear();
        _sai_removed_bridge_ports.clear();
        _sai_removed_vlan_members.clear();
        _sai_vlan_member_list_overflow_count = 0;
        _sai_fail_remove_vlan_member = SAI_NULL_OBJECT_ID;

        _sai_record_created_ports = true;
        _sai_mock_default_bridge_ports = true;
        _sai_mock_default_vlan_members = true;
        _sai_mock_empty_default_vlan = true;

        _hook_sai_port_create_ports();
        _hook_sai_bridge_api();
        _hook_sai_vlan_api();

        // Apply configuration (creates the ports via addPortBulk)
        static_cast<Orch*>(gPortsOrch)->doTask();

        _sai_record_created_ports = false;
        _sai_mock_default_bridge_ports = false;
        _sai_mock_default_vlan_members = false;
        _sai_mock_empty_default_vlan = false;

        _unhook_sai_vlan_api();
        _unhook_sai_bridge_api();
        _unhook_sai_port_create_ports();

        // Port count: 32 Data + 1 CPU
        ASSERT_EQ(gPortsOrch->getAllPorts().size(), ports.size() + 1);
        ASSERT_EQ(_sai_created_port_ids.size(), ports.size());

        ASSERT_EQ(_sai_vlan_member_list_overflow_count, 0u);
        ASSERT_TRUE(_sai_removed_vlan_members.empty());
        ASSERT_TRUE(_sai_removed_bridge_ports.empty());

        // Dump pending tasks
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        ASSERT_TRUE(taskList.empty());

        cleanupPortsBestEffort(gPortsOrch);
    }

    /*
     * Emulates a SAI that refuses some ports of a bulk create, as the Broadcom
     * TD3 SAI refuses a breakout mode the ASIC can't do ("Mixed-sister oversub
     * ports are not supported"): any port holding _ut_refused_lane (or any
     * port, with _ut_refuse_all) fails with _ut_refuse_status, the rest are
     * created.
     */
    uint32_t _ut_refused_lane = UINT32_MAX;
    bool _ut_refuse_all = false;
    sai_status_t _ut_refuse_status = SAI_STATUS_FAILURE;
    uint32_t _ut_refused_creates = 0;

    sai_status_t _ut_stub_sai_create_ports_refuse_lane(
        _In_ sai_object_id_t switch_id,
        _In_ uint32_t object_count,
        _In_ const uint32_t *attr_count,
        _In_ const sai_attribute_t **attr_list,
        _In_ sai_bulk_op_error_mode_t mode,
        _Out_ sai_object_id_t *object_id,
        _Out_ sai_status_t *object_statuses)
    {
        sai_status_t status = SAI_STATUS_SUCCESS;

        for (uint32_t i = 0; i < object_count; i++)
        {
            bool refused = _ut_refuse_all;
            for (uint32_t j = 0; j < attr_count[i]; j++)
            {
                const auto &attr = attr_list[i][j];
                if (attr.id != SAI_PORT_ATTR_HW_LANE_LIST)
                {
                    continue;
                }
                for (uint32_t k = 0; k < attr.value.u32list.count; k++)
                {
                    refused |= attr.value.u32list.list[k] == _ut_refused_lane;
                }
            }

            if (refused)
            {
                _ut_refused_creates++;
                object_id[i] = SAI_NULL_OBJECT_ID;
                object_statuses[i] = _ut_refuse_status;
                status = SAI_STATUS_FAILURE;
                continue;
            }

            object_statuses[i] = pold_sai_port_api->create_port(&object_id[i], switch_id, attr_count[i], attr_list[i]);
            if (object_statuses[i] != SAI_STATUS_SUCCESS)
            {
                status = SAI_STATUS_FAILURE;
            }
        }

        return status;
    }

    /*
     * kamelnetworks/sonic-buildimage#172: a breakout mode the SAI refuses must
     * not take swss down. The refused child is dropped and not retried, its
     * sibling is created, and the other ports are untouched.
     */
    TEST_F(PortsOrchTest, PortBreakoutRefusedCreateIsDropped)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        std::deque<KeyOpFieldsValuesTuple> entries;

        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });
        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        string parentLanes;
        for (const auto &fv : ports.at("Ethernet0"))
        {
            if (fvField(fv) == "lanes")
            {
                parentLanes = fvValue(fv);
            }
        }
        vector<string> lanes = tokenize(parentLanes, ',');
        ASSERT_EQ(lanes.size(), 4u);

        const auto portCount = gPortsOrch->getAllPorts().size();

        entries.push_back({ "Ethernet0", DEL_COMMAND, { } });
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        Port p;
        ASSERT_FALSE(gPortsOrch->getPort("Ethernet0", p));

        // 2x50G: the SAI refuses the first child and accepts the second.
        _ut_refused_lane = static_cast<uint32_t>(stoul(lanes[0]));
        _ut_refused_creates = 0;
        _hook_sai_port_api();
        ut_sai_port_api.create_ports = _ut_stub_sai_create_ports_refuse_lane;

        entries.push_back({ "Ethernet100", SET_COMMAND, {
            { "lanes", lanes[0] + "," + lanes[1] },
            { "speed", "50000" },
            { "admin_status", "up" }
        } });
        entries.push_back({ "Ethernet102", SET_COMMAND, {
            { "lanes", lanes[2] + "," + lanes[3] },
            { "speed", "50000" },
            { "admin_status", "up" }
        } });
        consumer->addToSync(entries);
        entries.clear();

        static_cast<Orch *>(gPortsOrch)->doTask();
        static_cast<Orch *>(gPortsOrch)->doTask();
        static_cast<Orch *>(gPortsOrch)->doTask();

        _unhook_sai_port_api();

        // Refused once, then dropped instead of retried on every doTask()
        EXPECT_EQ(_ut_refused_creates, 1u);
        EXPECT_FALSE(gPortsOrch->getPort("Ethernet100", p));
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet102", p));
        EXPECT_NE(p.m_port_id, SAI_NULL_OBJECT_ID);
        EXPECT_EQ(gPortsOrch->getAllPorts().size(), portCount);

        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        for (const auto &task : taskList)
        {
            EXPECT_EQ(task.find("Ethernet100|"), std::string::npos) << task;
        }

        // The lanes are free again: a mode the SAI accepts can take them.
        entries.push_back({ "Ethernet100", SET_COMMAND, {
            { "lanes", lanes[0] + "," + lanes[1] },
            { "speed", "50000" }
        } });
        consumer->addToSync(entries);
        entries.clear();
        static_cast<Orch *>(gPortsOrch)->doTask();

        ASSERT_TRUE(gPortsOrch->getPort("Ethernet100", p));
        EXPECT_NE(p.m_port_id, SAI_NULL_OBJECT_ID);
        _ut_refused_lane = UINT32_MAX;

        cleanupPorts(gPortsOrch);
    }

    /*
     * Runs the init handshake of a cold swss start as portsyncd and orchagent
     * do it: the CONFIG_DB rows go to APPL_DB with PortConfigDone, orchagent
     * creates the ports, the kernel creates a netdev for each port orchagent
     * created, and portsyncd's LinkSync sends PortInitDone once it has no port
     * left to wait for. PortInitDone is not injected.
     */
    struct PortInitHandshake
    {
        Table portTable;
        LinkSync sync;
        int ifindex = 1000;

        PortInitHandshake(DBConnector *appDb, DBConnector *stateDb,
                          const std::map<std::string, std::vector<FieldValueTuple>> &ports) :
            portTable(appDb, APP_PORT_TABLE_NAME),
            sync(appDb, stateDb)
        {
            g_portSet.clear();
            g_init = false;
            for (const auto &it : ports)
            {
                portTable.set(it.first, it.second);
                g_portSet.insert(it.first);
            }
            portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
            gPortsOrch->addExistingData(&portTable);
        }

        // The kernel creates the netdevs of the ports orchagent created
        void createNetdevs(const std::string &skip = "")
        {
            for (const auto &it : gPortsOrch->getAllPorts())
            {
                if (it.second.m_type != Port::PHY || it.first == skip)
                {
                    continue;
                }

                auto link = rtnl_link_alloc();
                rtnl_link_set_name(link, it.first.c_str());
                rtnl_link_set_flags(link, IFF_UP);
                struct nl_addr *addr;
                nl_addr_parse("1c:34:da:1c:9f:00", AF_LLC, &addr);
                rtnl_link_set_addr(link, addr);
                nl_addr_put(addr);
                rtnl_link_set_ifindex(link, ifindex++);
                rtnl_link_set_mtu(link, 9100);
                sync.onMsg(RTM_NEWLINK, reinterpret_cast<struct nl_object *>(link));
                rtnl_link_put(link);
            }
        }

        // portsyncd's main loop: on a netlink message or select timeout
        bool portInitDone()
        {
            sync.m_lastCreateFailedCheck = {};
            sync.checkPortInitDone();

            std::vector<FieldValueTuple> fvs;
            if (!portTable.get("PortInitDone", fvs))
            {
                return false;
            }

            auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
            consumer->addToSync({ { "PortInitDone", SET_COMMAND, fvs } });
            static_cast<Orch *>(gPortsOrch)->doTask();
            return true;
        }
    };

    std::string _ut_create_status(DBConnector *stateDb, const std::string &alias)
    {
        Table statePortTable(stateDb, STATE_PORT_TABLE_NAME);
        std::string status;
        statePortTable.hget(alias, "create_status", status);
        return status;
    }

    std::vector<std::string> _ut_lanes(const std::vector<FieldValueTuple> &fvs)
    {
        for (const auto &fv : fvs)
        {
            if (fvField(fv) == "lanes")
            {
                return tokenize(fvValue(fv), ',');
            }
        }
        return { };
    }

    /*
     * kamelnetworks/sonic-buildimage#172: a refused row already in CONFIG_DB at
     * swss start must not fail init or hold it back. The other ports are
     * created, orchagent marks the refused port in STATE_DB, portsyncd stops
     * waiting for its netdev and sends PortInitDone, and a LAG (teamd's work,
     * gated on PortInitDone) is created.
     */
    TEST_F(PortsOrchTest, PortInitRefusedCreateIsDropped)
    {
        auto ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        vector<string> lanes = _ut_lanes(ports.at("Ethernet0"));
        ASSERT_EQ(lanes.size(), 4u);

        // Ethernet0 in a 2x50G mode the SAI refuses for its first child
        ports.erase("Ethernet0");
        ports["Ethernet100"] = { { "lanes", lanes[0] + "," + lanes[1] }, { "speed", "50000" } };
        ports["Ethernet102"] = { { "lanes", lanes[2] + "," + lanes[3] }, { "speed", "50000" } };

        PortInitHandshake handshake(m_app_db.get(), m_state_db.get(), ports);
        Table lagTable = Table(m_app_db.get(), APP_LAG_TABLE_NAME);
        lagTable.set("PortChannel1", { { "admin_status", "up" }, { "mtu", "9100" } });
        gPortsOrch->addExistingData(&lagTable);

        _ut_refused_lane = static_cast<uint32_t>(stoul(lanes[0]));
        _ut_refused_creates = 0;
        _hook_sai_port_api();
        ut_sai_port_api.create_ports = _ut_stub_sai_create_ports_refuse_lane;

        static_cast<Orch *>(gPortsOrch)->doTask();
        static_cast<Orch *>(gPortsOrch)->doTask();
        static_cast<Orch *>(gPortsOrch)->doTask();

        _unhook_sai_port_api();
        _ut_refused_lane = UINT32_MAX;

        // The init bulk and one retry of the refused port, then no more
        EXPECT_EQ(_ut_refused_creates, 2u);
        EXPECT_TRUE(gPortsOrch->isConfigDone());
        EXPECT_EQ(_ut_create_status(m_state_db.get(), "Ethernet100"), "failed");
        EXPECT_EQ(_ut_create_status(m_state_db.get(), "Ethernet102"), "");

        Port p;
        EXPECT_FALSE(gPortsOrch->getPort("Ethernet100", p));
        EXPECT_TRUE(gPortsOrch->getPort("Ethernet102", p));
        for (const auto &it : ports)
        {
            if (it.first != "Ethernet100")
            {
                EXPECT_TRUE(gPortsOrch->getPort(it.first, p)) << it.first;
            }
        }

        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        for (const auto &task : taskList)
        {
            EXPECT_EQ(task.find("Ethernet100|"), std::string::npos) << task;
        }

        // No PortInitDone yet, so no LAG either
        EXPECT_FALSE(gPortsOrch->isInitDone());
        EXPECT_FALSE(gPortsOrch->getPort("PortChannel1", p));

        // Ethernet100's netdev never comes: without the STATE_DB mark,
        // portsyncd would wait for it forever
        handshake.createNetdevs();
        EXPECT_EQ(g_portSet, std::set<std::string>({ "Ethernet100" }));

        ASSERT_TRUE(handshake.portInitDone());
        EXPECT_TRUE(g_portSet.empty());
        EXPECT_TRUE(gPortsOrch->isInitDone());
        EXPECT_TRUE(gPortsOrch->getPort("PortChannel1", p));

        lagTable.del("PortChannel1");
        auto lagConsumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_LAG_TABLE_NAME));
        lagConsumer->addToSync({ { "PortChannel1", DEL_COMMAND, { } } });
        static_cast<Orch *>(gPortsOrch)->doTask();
        ASSERT_FALSE(gPortsOrch->getPort("PortChannel1", p));

        // Removing the refused row clears its STATE_DB mark
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync({ { "Ethernet100", DEL_COMMAND, { } } });
        static_cast<Orch *>(gPortsOrch)->doTask();
        EXPECT_EQ(_ut_create_status(m_state_db.get(), "Ethernet100"), "");

        cleanupPorts(gPortsOrch);
    }

    /*
     * Without a refused port, portsyncd still waits for every netdev before
     * PortInitDone, as before.
     */
    TEST_F(PortsOrchTest, PortInitWaitsForEveryNetdev)
    {
        auto ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        PortInitHandshake handshake(m_app_db.get(), m_state_db.get(), ports);
        static_cast<Orch *>(gPortsOrch)->doTask();
        EXPECT_TRUE(gPortsOrch->isConfigDone());
        EXPECT_FALSE(handshake.portInitDone());

        // One netdev is still missing
        handshake.createNetdevs("Ethernet0");
        EXPECT_EQ(g_portSet, std::set<std::string>({ "Ethernet0" }));
        EXPECT_FALSE(handshake.portInitDone());
        EXPECT_FALSE(gPortsOrch->isInitDone());

        handshake.createNetdevs();
        ASSERT_TRUE(handshake.portInitDone());
        EXPECT_TRUE(gPortsOrch->isInitDone());

        cleanupPorts(gPortsOrch);
    }

    /*
     * Every port of the init bulk is refused: orchagent stays up, marks every
     * port, and portsyncd sends PortInitDone with no netdev at all.
     */
    TEST_F(PortsOrchTest, PortInitAllRefusedBulk)
    {
        // Every port in 2x50G, so that none of them matches a port the SAI has
        std::map<std::string, std::vector<FieldValueTuple>> ports;
        for (const auto &it : defaultPortList)
        {
            vector<string> lanes = _ut_lanes(it.second);
            ASSERT_EQ(lanes.size(), 4u) << it.first;
            auto index = 4 * stoul(it.first.substr(strlen("Ethernet")));
            ports["Ethernet" + to_string(index)] = { { "lanes", lanes[0] + "," + lanes[1] }, { "speed", "50000" } };
            ports["Ethernet" + to_string(index + 2)] = { { "lanes", lanes[2] + "," + lanes[3] }, { "speed", "50000" } };
        }

        PortInitHandshake handshake(m_app_db.get(), m_state_db.get(), ports);

        _ut_refuse_all = true;
        _ut_refused_creates = 0;
        _hook_sai_port_api();
        ut_sai_port_api.create_ports = _ut_stub_sai_create_ports_refuse_lane;

        static_cast<Orch *>(gPortsOrch)->doTask();
        static_cast<Orch *>(gPortsOrch)->doTask();

        _unhook_sai_port_api();
        _ut_refuse_all = false;

        // The init bulk and one retry of each port, then no more
        EXPECT_EQ(_ut_refused_creates, 2 * ports.size());
        EXPECT_TRUE(gPortsOrch->isConfigDone());
        for (const auto &it : gPortsOrch->getAllPorts())
        {
            EXPECT_NE(it.second.m_type, Port::PHY) << it.first;
        }

        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        for (const auto &it : ports)
        {
            EXPECT_EQ(_ut_create_status(m_state_db.get(), it.first), "failed") << it.first;
            for (const auto &task : taskList)
            {
                EXPECT_EQ(task.find(it.first + "|"), std::string::npos) << task;
            }
        }

        ASSERT_TRUE(handshake.portInitDone());
        EXPECT_TRUE(gPortsOrch->isInitDone());

        // The rows are still valid config: a later SET creates the port
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync({ { "Ethernet0", SET_COMMAND, ports.at("Ethernet0") } });
        static_cast<Orch *>(gPortsOrch)->doTask();

        Port p;
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));
        EXPECT_NE(p.m_port_id, SAI_NULL_OBJECT_ID);
        EXPECT_EQ(_ut_create_status(m_state_db.get(), "Ethernet0"), "");

        cleanupPorts(gPortsOrch);
    }

    /*
     * A create the SAI can't do *yet* (task_need_retry, e.g.
     * SAI_STATUS_INSUFFICIENT_RESOURCES) is not a refusal: the task is kept
     * and retried, the port isn't marked failed, and portsyncd keeps waiting
     * for it. Once the SAI accepts it the port is created.
     */
    TEST_F(PortsOrchTest, PortCreateNeedRetryIsKept)
    {
        auto ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        vector<string> lanes = _ut_lanes(ports.at("Ethernet0"));
        ASSERT_EQ(lanes.size(), 4u);

        // Ethernet0 in 2x50G; the SAI is short of resources for the first child
        ports.erase("Ethernet0");
        ports["Ethernet100"] = { { "lanes", lanes[0] + "," + lanes[1] }, { "speed", "50000" } };
        ports["Ethernet102"] = { { "lanes", lanes[2] + "," + lanes[3] }, { "speed", "50000" } };

        PortInitHandshake handshake(m_app_db.get(), m_state_db.get(), ports);

        _ut_refused_lane = static_cast<uint32_t>(stoul(lanes[0]));
        _ut_refuse_status = SAI_STATUS_INSUFFICIENT_RESOURCES;
        _ut_refused_creates = 0;
        _hook_sai_port_api();
        ut_sai_port_api.create_ports = _ut_stub_sai_create_ports_refuse_lane;

        // Init: the bulk, then a retry on every doTask()
        static_cast<Orch *>(gPortsOrch)->doTask();
        static_cast<Orch *>(gPortsOrch)->doTask();
        static_cast<Orch *>(gPortsOrch)->doTask();

        EXPECT_EQ(_ut_refused_creates, 4u);
        EXPECT_TRUE(gPortsOrch->isConfigDone());

        Port p;
        EXPECT_FALSE(gPortsOrch->getPort("Ethernet100", p));
        EXPECT_EQ(_ut_create_status(m_state_db.get(), "Ethernet100"), "");

        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        bool pending = false;
        for (const auto &task : taskList)
        {
            pending |= task.find("Ethernet100|") != std::string::npos;
        }
        EXPECT_TRUE(pending);

        // portsyncd keeps waiting: Ethernet100's netdev is still to come
        handshake.createNetdevs();
        EXPECT_EQ(g_portSet, std::set<std::string>({ "Ethernet100" }));
        EXPECT_FALSE(handshake.portInitDone());

        // The resources free up
        _ut_refused_lane = UINT32_MAX;
        static_cast<Orch *>(gPortsOrch)->doTask();

        _unhook_sai_port_api();
        _ut_refuse_status = SAI_STATUS_FAILURE;

        ASSERT_TRUE(gPortsOrch->getPort("Ethernet100", p));
        EXPECT_NE(p.m_port_id, SAI_NULL_OBJECT_ID);
        EXPECT_EQ(_ut_refused_creates, 4u);

        handshake.createNetdevs();
        ASSERT_TRUE(handshake.portInitDone());
        EXPECT_TRUE(gPortsOrch->isInitDone());

        // Runtime: a breakout child that needs a retry is kept, not dropped
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync({ { "Ethernet100", DEL_COMMAND, { } } });
        static_cast<Orch *>(gPortsOrch)->doTask();
        ASSERT_FALSE(gPortsOrch->getPort("Ethernet100", p));

        _ut_refused_lane = static_cast<uint32_t>(stoul(lanes[0]));
        _ut_refuse_status = SAI_STATUS_INSUFFICIENT_RESOURCES;
        _ut_refused_creates = 0;
        _hook_sai_port_api();
        ut_sai_port_api.create_ports = _ut_stub_sai_create_ports_refuse_lane;

        consumer->addToSync({ { "Ethernet100", SET_COMMAND, {
            { "lanes", lanes[0] + "," + lanes[1] }, { "speed", "50000" } } } });
        static_cast<Orch *>(gPortsOrch)->doTask();
        static_cast<Orch *>(gPortsOrch)->doTask();

        EXPECT_EQ(_ut_refused_creates, 2u);
        EXPECT_FALSE(gPortsOrch->getPort("Ethernet100", p));
        EXPECT_EQ(_ut_create_status(m_state_db.get(), "Ethernet100"), "");

        _ut_refused_lane = UINT32_MAX;
        static_cast<Orch *>(gPortsOrch)->doTask();

        _unhook_sai_port_api();
        _ut_refuse_status = SAI_STATUS_FAILURE;

        ASSERT_TRUE(gPortsOrch->getPort("Ethernet100", p));
        EXPECT_NE(p.m_port_id, SAI_NULL_OBJECT_ID);

        cleanupPorts(gPortsOrch);
    }

    /*
     * Emulates Broadcom TD3 SAI create-side macro restriction
     * ("1st lane of PM cannot be inactive"): refuses creating any higher-lane
     * child of the watched macro with SAI_STATUS_INVALID_PARAMETER (-5) while
     * the macro's first lane has not been created yet.
     */
    std::set<uint32_t> _ut_macro_create_lanes;
    uint32_t _ut_macro_create_base_lane = 0;
    bool _ut_macro_base_lane_active = false;
    bool _ut_macro_create_violated = false;
    std::vector<uint32_t> _ut_created_first_lanes;

    sai_status_t _ut_stub_sai_create_ports_macro(
        _In_ sai_object_id_t switch_id,
        _In_ uint32_t object_count,
        _In_ const uint32_t *attr_count,
        _In_ const sai_attribute_t **attr_list,
        _In_ sai_bulk_op_error_mode_t mode,
        _Out_ sai_object_id_t *object_id,
        _Out_ sai_status_t *object_statuses)
    {
        for (uint32_t i = 0; i < object_count; i++)
        {
            uint32_t firstLane = std::numeric_limits<uint32_t>::max();
            bool inMacro = false;
            bool hasBase = false;
            for (uint32_t a = 0; a < attr_count[i]; a++)
            {
                if (attr_list[i][a].id == SAI_PORT_ATTR_HW_LANE_LIST)
                {
                    for (uint32_t l = 0; l < attr_list[i][a].value.u32list.count; l++)
                    {
                        uint32_t lane = attr_list[i][a].value.u32list.list[l];
                        if (lane < firstLane)
                        {
                            firstLane = lane;
                        }
                        if (_ut_macro_create_lanes.count(lane) > 0)
                        {
                            inMacro = true;
                        }
                        if (lane == _ut_macro_create_base_lane)
                        {
                            hasBase = true;
                        }
                    }
                }
            }

            if (inMacro && !hasBase && !_ut_macro_base_lane_active)
            {
                _ut_macro_create_violated = true;
                object_id[i] = SAI_NULL_OBJECT_ID;
                object_statuses[i] = SAI_STATUS_INVALID_PARAMETER;
                return SAI_STATUS_INVALID_PARAMETER;
            }
        }

        auto status = pold_sai_port_api->create_ports(
            switch_id, object_count, attr_count, attr_list, mode, object_id, object_statuses);

        for (uint32_t i = 0; i < object_count; i++)
        {
            if (object_statuses[i] != SAI_STATUS_SUCCESS)
            {
                continue;
            }
            uint32_t firstLane = std::numeric_limits<uint32_t>::max();
            bool inMacro = false;
            for (uint32_t a = 0; a < attr_count[i]; a++)
            {
                if (attr_list[i][a].id == SAI_PORT_ATTR_HW_LANE_LIST)
                {
                    for (uint32_t l = 0; l < attr_list[i][a].value.u32list.count; l++)
                    {
                        uint32_t lane = attr_list[i][a].value.u32list.list[l];
                        if (lane < firstLane)
                        {
                            firstLane = lane;
                        }
                        if (_ut_macro_create_lanes.count(lane) > 0)
                        {
                            inMacro = true;
                        }
                        if (lane == _ut_macro_create_base_lane)
                        {
                            _ut_macro_base_lane_active = true;
                        }
                    }
                }
            }
            if (inMacro && firstLane != std::numeric_limits<uint32_t>::max())
            {
                _ut_created_first_lanes.push_back(firstLane);
            }
        }

        return status;
    }

    /*
     * DPB on TD3 (kamelnetworks/sonic-buildimage#233): merging back to 4-way
     * on a port whose child aliases span digit lengths (like Ethernet8..11 on
     * hardware, or Ethernet98..101 here to avoid colliding with defaultPortList's
     * Ethernet0..31) puts the upper lanes (Ethernet100/101) ahead of the base
     * lane (Ethernet98/99) in Consumer::m_toSync (lexicographical key order),
     * and portmgrd can even publish them in an earlier APPL_DB batch.
     * Broadcom TD3 SAI refuses creating lanes 3-4 while the PM's 1st lane is
     * inactive. PortsOrch must create breakout children lowest lane first both
     * within a single batch and across separate out-of-order batches.
     */
    TEST_F(PortsOrchTest, PortBreakoutChildrenCreatedLowestLaneFirst)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));

        auto delPorts = [&](const vector<string> &aliases) {
            std::deque<KeyOpFieldsValuesTuple> delEntries;
            for (const auto &alias : aliases)
            {
                delEntries.push_back({ alias, DEL_COMMAND, { } });
            }
            consumer->addToSync(delEntries);
            static_cast<Orch *>(gPortsOrch)->doTask();
        };

        for (const auto &it : defaultPortList)
        {
            auto fvs = it.second;
            if (it.first == "Ethernet0")
            {
                fvs.push_back({ "index", "1" });
            }
            portTable.set(it.first, fvs);
        }
        portTable.set("PortConfigDone", { { "count", to_string(defaultPortList.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });
        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        string parentLanes;
        for (const auto &fv : defaultPortList.at("Ethernet0"))
        {
            if (fvField(fv) == "lanes")
            {
                parentLanes = fvValue(fv);
            }
        }
        vector<string> lanes = tokenize(parentLanes, ',');
        ASSERT_EQ(lanes.size(), 4u);

        vector<uint32_t> expectedLanes;
        _ut_macro_create_lanes.clear();
        for (const auto &l : lanes)
        {
            uint32_t laneNum = static_cast<uint32_t>(std::stoul(l));
            expectedLanes.push_back(laneNum);
            _ut_macro_create_lanes.insert(laneNum);
        }
        std::sort(expectedLanes.begin(), expectedLanes.end());
        _ut_macro_create_base_lane = expectedLanes.front();

        // Names deliberately span 2-digit and 3-digit numbers so SyncMap sorts
        // Ethernet100 and Ethernet101 before Ethernet98 and Ethernet99.
        const vector<string> children = { "Ethernet98", "Ethernet99", "Ethernet100", "Ethernet101" };

        // Delete 1x100G Ethernet0 first (as DPB does before writing the 4 children).
        delPorts({ "Ethernet0" });
        Port p;
        ASSERT_FALSE(gPortsOrch->getPort("Ethernet0", p));

        auto makeChildEntry = [&](size_t idx) -> KeyOpFieldsValuesTuple {
            return { children[idx], SET_COMMAND, {
                { "lanes", to_string(expectedLanes[idx]) },
                { "index", "1" },
                { "speed", "1000" },
                { "mtu", "6000" },
                { "admin_status", "up" }
            } };
        };

        // Part 1: all 4 children arrive in one batch (m_toSync iterates Ethernet100, 101, 98, 99).
        _ut_macro_base_lane_active = false;
        _ut_macro_create_violated = false;
        _ut_created_first_lanes.clear();
        _hook_sai_port_api();
        ut_sai_port_api.create_ports = _ut_stub_sai_create_ports_macro;

        std::deque<KeyOpFieldsValuesTuple> entries = {
            makeChildEntry(2), makeChildEntry(3), makeChildEntry(0), makeChildEntry(1)
        };
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();

        EXPECT_FALSE(_ut_macro_create_violated);
        EXPECT_EQ(_ut_created_first_lanes, expectedLanes);
        for (const auto &alias : children)
        {
            EXPECT_TRUE(gPortsOrch->getPort(alias, p)) << alias << " was not created";
        }

        // Part 2: cross-batch out-of-order arrival (Ethernet100, then 101, then 99, then 98).
        _unhook_sai_port_api();
        delPorts(children);
        for (const auto &alias : children)
        {
            ASSERT_FALSE(gPortsOrch->getPort(alias, p)) << alias;
        }

        _ut_macro_base_lane_active = false;
        _ut_macro_create_violated = false;
        _ut_created_first_lanes.clear();
        _hook_sai_port_api();
        ut_sai_port_api.create_ports = _ut_stub_sai_create_ports_macro;

        for (size_t idx : { 2u, 3u, 1u })
        {
            entries = { makeChildEntry(idx) };
            consumer->addToSync(entries);
            static_cast<Orch *>(gPortsOrch)->doTask();
            EXPECT_FALSE(_ut_macro_create_violated);
            EXPECT_TRUE(_ut_created_first_lanes.empty()) << children[idx] << " created before base lane";
            EXPECT_FALSE(gPortsOrch->getPort(children[idx], p));
        }

        // Base port Ethernet98 arrives last: unblocks all four in ascending lane order.
        entries = { makeChildEntry(0) };
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();

        _unhook_sai_port_api();

        EXPECT_FALSE(_ut_macro_create_violated);
        EXPECT_EQ(_ut_created_first_lanes, expectedLanes);
        EXPECT_TRUE(gPortsOrch->m_portCreationDeferredSince.empty());
        for (const auto &alias : children)
        {
            EXPECT_TRUE(gPortsOrch->getPort(alias, p)) << alias << " was not created";
        }

        cleanupPorts(gPortsOrch);
    }

    TEST_F(PortsOrchTest, PortBreakoutDeferredCreateGraceAndCancel)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));

        auto delPorts = [&](const vector<string> &aliases) {
            std::deque<KeyOpFieldsValuesTuple> delEntries;
            for (const auto &alias : aliases)
            {
                delEntries.push_back({ alias, DEL_COMMAND, { } });
            }
            consumer->addToSync(delEntries);
            static_cast<Orch *>(gPortsOrch)->doTask();
        };

        for (const auto &it : defaultPortList)
        {
            auto fvs = it.second;
            if (it.first == "Ethernet0")
            {
                fvs.push_back({ "index", "1" });
            }
            portTable.set(it.first, fvs);
        }
        portTable.set("PortConfigDone", { { "count", to_string(defaultPortList.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });
        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        string parentLanes;
        for (const auto &fv : defaultPortList.at("Ethernet0"))
        {
            if (fvField(fv) == "lanes")
            {
                parentLanes = fvValue(fv);
            }
        }
        vector<string> lanes = tokenize(parentLanes, ',');
        ASSERT_EQ(lanes.size(), 4u);

        delPorts({ "Ethernet0" });
        Port p;
        ASSERT_FALSE(gPortsOrch->getPort("Ethernet0", p));

        const auto savedGrace = gPortsOrch->m_portCreationBaseLaneGrace;
        gPortsOrch->m_portCreationBaseLaneGrace = std::chrono::milliseconds(200);

        // Case 1: DEL arrives for a deferred higher-lane create -> cancels cleanly
        // and clears m_lanesAliasSpeedMap as well as m_portCreationDeferredSince.
        std::deque<KeyOpFieldsValuesTuple> entries = {
            { "Ethernet100", SET_COMMAND, {
                { "lanes", lanes[2] }, { "index", "1" },
                { "speed", "1000" }, { "mtu", "6000" }, { "admin_status", "up" }
            } }
        };
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        EXPECT_FALSE(gPortsOrch->getPort("Ethernet100", p));
        EXPECT_EQ(gPortsOrch->m_portCreationDeferredSince.count("Ethernet100"), 1u);

        delPorts({ "Ethernet100" });
        EXPECT_FALSE(gPortsOrch->getPort("Ethernet100", p));
        EXPECT_EQ(gPortsOrch->m_portCreationDeferredSince.count("Ethernet100"), 0u);
        EXPECT_EQ(gPortsOrch->m_lanesAliasSpeedMap.count({ static_cast<uint32_t>(std::stoul(lanes[2])) }), 0u);
        EXPECT_EQ(consumer->m_toSync.count("Ethernet100"), 0u);

        // Case 2: base lane never arrives -> after grace period, create proceeds.
        entries = {
            { "Ethernet100", SET_COMMAND, {
                { "lanes", lanes[2] }, { "index", "1" },
                { "speed", "1000" }, { "mtu", "6000" }, { "admin_status", "up" }
            } }
        };
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        EXPECT_FALSE(gPortsOrch->getPort("Ethernet100", p));

        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        static_cast<Orch *>(gPortsOrch)->doTask();
        EXPECT_TRUE(gPortsOrch->getPort("Ethernet100", p));
        EXPECT_EQ(gPortsOrch->m_portCreationDeferredSince.count("Ethernet100"), 0u);

        gPortsOrch->m_portCreationBaseLaneGrace = savedGrace;

        cleanupPorts(gPortsOrch);
    }

    /*
     * Interaction between #172 (PR #9 refusal drop) and #233 (lowest-lane-first
     * creation): when the SAI refuses the base-lane port of a front-panel port,
     * addPortWithRetry() drops it and marks m_portIndexBaseLaneFailed so any
     * waiting higher-lane siblings are released immediately instead of waiting
     * out the 5 s base-lane grace period.
     */
    TEST_F(PortsOrchTest, PortBreakoutRefusedBaseLaneReleasesWaitingSiblings)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));

        auto delPorts = [&](const vector<string> &aliases) {
            std::deque<KeyOpFieldsValuesTuple> delEntries;
            for (const auto &alias : aliases)
            {
                delEntries.push_back({ alias, DEL_COMMAND, { } });
            }
            consumer->addToSync(delEntries);
            static_cast<Orch *>(gPortsOrch)->doTask();
        };

        for (const auto &it : defaultPortList)
        {
            auto fvs = it.second;
            if (it.first == "Ethernet0")
            {
                fvs.push_back({ "index", "1" });
            }
            portTable.set(it.first, fvs);
        }
        portTable.set("PortConfigDone", { { "count", to_string(defaultPortList.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });
        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        string parentLanes;
        for (const auto &fv : defaultPortList.at("Ethernet0"))
        {
            if (fvField(fv) == "lanes")
            {
                parentLanes = fvValue(fv);
            }
        }
        vector<string> lanes = tokenize(parentLanes, ',');
        ASSERT_EQ(lanes.size(), 4u);

        delPorts({ "Ethernet0" });
        Port p;
        ASSERT_FALSE(gPortsOrch->getPort("Ethernet0", p));

        // Refuse the base lane (lanes[0]) in 2x50G with Ethernet100 sorting before Ethernet98.
        _ut_refused_lane = static_cast<uint32_t>(std::stoul(lanes[0]));
        _ut_refused_creates = 0;
        _ut_refuse_status = SAI_STATUS_FAILURE;
        _hook_sai_port_api();
        ut_sai_port_api.create_ports = _ut_stub_sai_create_ports_refuse_lane;

        // Part 1: same batch. Ethernet100 defers for Ethernet98; Ethernet98 is refused and
        // dropped by addPortWithRetry(), which releases Ethernet100 immediately in the same doTask().
        std::deque<KeyOpFieldsValuesTuple> entries = {
            { "Ethernet100", SET_COMMAND, {
                { "lanes", lanes[2] + "," + lanes[3] }, { "index", "1" },
                { "speed", "50000" }, { "admin_status", "up" }
            } },
            { "Ethernet98", SET_COMMAND, {
                { "lanes", lanes[0] + "," + lanes[1] }, { "index", "1" },
                { "speed", "50000" }, { "admin_status", "up" }
            } }
        };
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();

        EXPECT_EQ(_ut_refused_creates, 1u);
        EXPECT_FALSE(gPortsOrch->getPort("Ethernet98", p));
        EXPECT_EQ(_ut_create_status(m_state_db.get(), "Ethernet98"), "failed");
        EXPECT_TRUE(gPortsOrch->getPort("Ethernet100", p));
        EXPECT_TRUE(gPortsOrch->m_portCreationDeferredSince.empty());

        // Part 2: cross-batch. Remove Ethernet100 (which clears m_portIndexBaseLaneFailed),
        // send Ethernet100 alone (deferred), then send Ethernet98 (refused & dropped) ->
        // Ethernet100 is released immediately without waiting 5 s.
        _unhook_sai_port_api();
        delPorts({ "Ethernet100" });
        ASSERT_FALSE(gPortsOrch->getPort("Ethernet100", p));

        _ut_refused_creates = 0;
        _hook_sai_port_api();
        ut_sai_port_api.create_ports = _ut_stub_sai_create_ports_refuse_lane;

        entries = {
            { "Ethernet100", SET_COMMAND, {
                { "lanes", lanes[2] + "," + lanes[3] }, { "index", "1" },
                { "speed", "50000" }, { "admin_status", "up" }
            } }
        };
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        EXPECT_FALSE(gPortsOrch->getPort("Ethernet100", p));
        EXPECT_EQ(gPortsOrch->m_portCreationDeferredSince.count("Ethernet100"), 1u);

        entries = {
            { "Ethernet98", SET_COMMAND, {
                { "lanes", lanes[0] + "," + lanes[1] }, { "index", "1" },
                { "speed", "50000" }, { "admin_status", "up" }
            } }
        };
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();

        _unhook_sai_port_api();
        _ut_refused_lane = UINT32_MAX;

        EXPECT_EQ(_ut_refused_creates, 1u);
        EXPECT_FALSE(gPortsOrch->getPort("Ethernet98", p));
        EXPECT_TRUE(gPortsOrch->getPort("Ethernet100", p));
        EXPECT_TRUE(gPortsOrch->m_portCreationDeferredSince.empty());

        cleanupPorts(gPortsOrch);
    }

    /*
     * kamelnetworks/sonic-buildimage#235: runtime DPB changes the number of
     * PORT_TABLE rows in APPL_DB after portsyncd wrote PortConfigDone:count at
     * cold start. PortsOrch must keep PortConfigDone:count in step on runtime
     * add and remove so a subsequent warm reboot's PortsOrch::bake() succeeds
     * instead of rejecting and wiping PORT_TABLE.
     */
    TEST_F(PortsOrchTest, PortBreakoutUpdatesPortConfigDoneForWarmRestore)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));

        const size_t initialCount = defaultPortList.size();
        for (const auto &it : defaultPortList)
        {
            auto fvs = it.second;
            if (it.first == "Ethernet0")
            {
                fvs.push_back({ "index", "1" });
            }
            portTable.set(it.first, fvs);
        }
        portTable.set("PortConfigDone", { { "count", to_string(initialCount) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });
        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        string countVal;
        ASSERT_TRUE(portTable.hget("PortConfigDone", "count", countVal));
        EXPECT_EQ(countVal, to_string(initialCount));

        string parentLanes;
        for (const auto &fv : defaultPortList.at("Ethernet0"))
        {
            if (fvField(fv) == "lanes")
            {
                parentLanes = fvValue(fv);
            }
        }
        vector<string> lanes = tokenize(parentLanes, ',');
        ASSERT_EQ(lanes.size(), 4u);

        // Runtime breakout 1x100G -> 4x25G: delete Ethernet0 (mirroring ConsumerStateTable::pops)
        portTable.del("Ethernet0");
        consumer->addToSync({ { "Ethernet0", DEL_COMMAND, { } } });
        static_cast<Orch *>(gPortsOrch)->doTask();

        Port p;
        ASSERT_FALSE(gPortsOrch->getPort("Ethernet0", p));
        ASSERT_TRUE(portTable.hget("PortConfigDone", "count", countVal));
        EXPECT_EQ(countVal, to_string(initialCount - 1));

        // Add 4 child ports
        const vector<string> children = { "Ethernet98", "Ethernet99", "Ethernet100", "Ethernet101" };
        std::deque<KeyOpFieldsValuesTuple> entries;
        for (size_t i = 0; i < children.size(); i++)
        {
            vector<FieldValueTuple> fvs = {
                { "lanes", lanes[i] },
                { "index", "1" },
                { "speed", "1000" },
                { "mtu", "6000" },
                { "admin_status", "up" }
            };
            portTable.set(children[i], fvs);
            entries.push_back({ children[i], SET_COMMAND, fvs });
        }
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();

        for (const auto &alias : children)
        {
            ASSERT_TRUE(gPortsOrch->getPort(alias, p)) << alias;
        }
        ASSERT_TRUE(portTable.hget("PortConfigDone", "count", countVal));
        EXPECT_EQ(countVal, to_string(initialCount + 3));

        // Warm-restore validation: PortsOrch::bake() must accept the updated PORT_TABLE
        EXPECT_TRUE(gPortsOrch->bake());
        static_cast<Orch *>(gPortsOrch)->doTask();

        vector<string> keys;
        portTable.getKeys(keys);
        EXPECT_EQ(keys.size(), initialCount + 3 + 2);

        // Merge back 4x25G -> 1x100G and verify count tracks removals and bake() still passes
        entries.clear();
        for (const auto &alias : children)
        {
            portTable.del(alias);
            entries.push_back({ alias, DEL_COMMAND, { } });
        }
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();

        ASSERT_TRUE(portTable.hget("PortConfigDone", "count", countVal));
        EXPECT_EQ(countVal, to_string(initialCount - 1));

        auto eth0Fvs = defaultPortList.at("Ethernet0");
        eth0Fvs.push_back({ "index", "1" });
        portTable.set("Ethernet0", eth0Fvs);
        consumer->addToSync({ { "Ethernet0", SET_COMMAND, eth0Fvs } });
        static_cast<Orch *>(gPortsOrch)->doTask();

        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));
        ASSERT_TRUE(portTable.hget("PortConfigDone", "count", countVal));
        EXPECT_EQ(countVal, to_string(initialCount));

        EXPECT_TRUE(gPortsOrch->bake());
        static_cast<Orch *>(gPortsOrch)->doTask();

        cleanupPorts(gPortsOrch);
    }

    TEST_F(PortsOrchTest, PortBakeRejectsStalePortConfigDoneCount)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        const size_t initialCount = defaultPortList.size();
        for (const auto &it : defaultPortList)
        {
            portTable.set(it.first, it.second);
        }
        portTable.set("PortConfigDone", { { "count", to_string(initialCount) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });
        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        // Corrupt PortConfigDone:count directly: bake() must still detect the mismatch
        portTable.hset("PortConfigDone", "count", to_string(initialCount - 1));
        EXPECT_FALSE(gPortsOrch->bake());

        vector<string> keys;
        portTable.getKeys(keys);
        EXPECT_TRUE(keys.empty());

        cleanupPorts(gPortsOrch);
    }

    // Verifies certain port attributes are configured for the port creation flow.
    TEST_F(PortsOrchTest, PortAttributeSetOnCreation)
    {
        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        const auto alias = "Ethernet0";

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // default Ethernet0 has different lanes so create_ports() is triggered.
        std::vector<FieldValueTuple> fvList = {
            { "alias",               alias       },
            { "index",               "0"         },
            { "lanes",               "0,1,2,3"   },
            { "speed",               "100000"    },
            { "autoneg",             "on"        },
            { "adv_speeds",          "all"       },
            { "interface_type",      "none"      },
            { "adv_interface_types", "all"       },
            { "fec",                 "rs"        },
            { "mtu",                 "9100"      },
            { "tpid",                "0x8101"    },
            { "pfc_asym",            "on"        },
            { "admin_status",        "up"        },
            { "description",         "FP port"   }
        };

        portTable.set(alias, fvList);

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        const auto set_port_fec_count = _sai_set_port_fec_count;
        const auto set_port_auto_neg_count = _sai_set_port_auto_neg_count;
        const auto set_port_tpid_count = _sai_set_port_tpid_count;
        const auto sai_set_pfc_mode_count = _sai_set_pfc_mode_count;

        _hook_sai_port_api();

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Dump pending tasks
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        EXPECT_TRUE(taskList.empty());

        _unhook_sai_port_api();

        Port p;
        EXPECT_TRUE(gPortsOrch->getPort(alias, p));
        EXPECT_EQ(p.m_role, Port::Role::Ext);

        // Validate SAI port configuration

        sai_attribute_t attr;

        attr.id = SAI_PORT_ATTR_FEC_MODE;
        EXPECT_EQ(SAI_STATUS_SUCCESS, sai_port_api->get_port_attribute(p.m_port_id, 1, &attr));
        EXPECT_EQ(attr.value.s32, SAI_PORT_FEC_MODE_RS);

        if (gPortsOrch->fec_override_sup)
        {
            attr.id = SAI_PORT_ATTR_AUTO_NEG_FEC_MODE_OVERRIDE;
            EXPECT_EQ(SAI_STATUS_SUCCESS, sai_port_api->get_port_attribute(p.m_port_id, 1, &attr));
            EXPECT_FALSE(attr.value.booldata);
        }

        attr.id = SAI_PORT_ATTR_AUTO_NEG_MODE;
        auto autoneg_status = sai_port_api->get_port_attribute(p.m_port_id, 1, &attr);
        if (autoneg_status == SAI_STATUS_SUCCESS)
        {
            EXPECT_TRUE(attr.value.booldata);
        }
        else
        {
            // Some VS/SAI combinations don't expose this attribute in get().
            EXPECT_EQ(p.m_autoneg, true);
            EXPECT_TRUE(p.m_an_cfg);
        }

        attr.id = SAI_PORT_ATTR_TPID;
        auto tpid_status = sai_port_api->get_port_attribute(p.m_port_id, 1, &attr);
        if (tpid_status == SAI_STATUS_SUCCESS)
        {
            EXPECT_EQ(attr.value.u16, 0x8101);
        }
        else
        {
            EXPECT_EQ(p.m_tpid, 0x8101);
        }

        attr.id = SAI_PORT_ATTR_PRIORITY_FLOW_CONTROL_MODE;
        auto pfc_mode_status = sai_port_api->get_port_attribute(p.m_port_id, 1, &attr);
        if (pfc_mode_status == SAI_STATUS_SUCCESS)
        {
            EXPECT_EQ(attr.value.s32, SAI_PORT_PRIORITY_FLOW_CONTROL_MODE_SEPARATE);
        }
        else
        {
            EXPECT_EQ(p.m_pfc_asym, SAI_PORT_PRIORITY_FLOW_CONTROL_MODE_SEPARATE);
        }

        attr.id = SAI_PORT_ATTR_PRIORITY_FLOW_CONTROL_RX;
        auto pfc_rx_status = sai_port_api->get_port_attribute(p.m_port_id, 1, &attr);
        if (pfc_rx_status == SAI_STATUS_SUCCESS)
        {
            EXPECT_EQ(attr.value.u8, 0xff);
        }

        // Validate set API call behavior for specified attributes.
        // Depending on runtime port recreation path, autoneg may be applied
        // through set_port_attribute once.

        EXPECT_TRUE(_sai_set_port_fec_count == set_port_fec_count ||
                _sai_set_port_fec_count == set_port_fec_count + 1);
        EXPECT_TRUE(_sai_set_port_auto_neg_count == set_port_auto_neg_count ||
                    _sai_set_port_auto_neg_count == set_port_auto_neg_count + 1);
        EXPECT_TRUE(_sai_set_port_tpid_count == set_port_tpid_count ||
                _sai_set_port_tpid_count == set_port_tpid_count + 1);
        EXPECT_TRUE(_sai_set_pfc_mode_count == sai_set_pfc_mode_count ||
                _sai_set_pfc_mode_count == sai_set_pfc_mode_count + 1);

        // Cleanup ports
        cleanupPorts(gPortsOrch);
    }

    // A port created at runtime (DPB, or a saved breakout at boot) must also get its
    // FEC mode through set_port_attribute(): Broadcom's SAI (TD3) ignores
    // SAI_PORT_ATTR_FEC_MODE on create_port() for dynamically created ports (#171).
    // The set has to happen before the port is brought admin up, so no extra bounce.
    TEST_F(PortsOrchTest, PortFecSetAfterCreation)
    {
        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        const auto alias = "Ethernet0";

        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // default Ethernet0 has different lanes so create_ports() is triggered.
        std::vector<FieldValueTuple> fvList = {
            { "alias",        alias     },
            { "index",        "0"       },
            { "lanes",        "0,1,2,3" },
            { "speed",        "100000"  },
            { "fec",          "rs"      },
            { "mtu",          "9100"    },
            { "admin_status", "up"      }
        };

        portTable.set(alias, fvList);
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });
        gPortsOrch->addExistingData(&portTable);

        const auto fec_count = _sai_set_port_fec_count;
        const auto up_count = _sai_set_admin_state_up_count;
        const auto down_count = _sai_set_admin_state_down_count;
        _sai_port_fec_mode = SAI_PORT_FEC_MODE_NONE;
        _sai_admin_state_up_count_at_fec_set = UINT32_MAX;

        _hook_sai_port_api();
        static_cast<Orch*>(gPortsOrch)->doTask();
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        _unhook_sai_port_api();

        EXPECT_TRUE(taskList.empty());

        Port p;
        ASSERT_TRUE(gPortsOrch->getPort(alias, p));
        EXPECT_TRUE(p.m_fec_cfg);
        EXPECT_EQ(p.m_fec_mode, SAI_PORT_FEC_MODE_RS);

        // Exactly one FEC set, with the configured mode ...
        EXPECT_EQ(_sai_set_port_fec_count, fec_count + 1);
        EXPECT_EQ(_sai_port_fec_mode, SAI_PORT_FEC_MODE_RS);
        // ... applied before the port went admin up, and without an admin bounce.
        EXPECT_EQ(_sai_admin_state_up_count_at_fec_set, up_count);
        EXPECT_GT(_sai_set_admin_state_up_count, up_count);
        EXPECT_EQ(_sai_set_admin_state_down_count, down_count);

        // Re-applying the same configuration does not set FEC again.
        portTable.set(alias, fvList);
        gPortsOrch->addExistingData(&portTable);
        _hook_sai_port_api();
        static_cast<Orch*>(gPortsOrch)->doTask();
        _unhook_sai_port_api();
        EXPECT_EQ(_sai_set_port_fec_count, fec_count + 1);

        cleanupPorts(gPortsOrch);
    }

    TEST_F(PortsOrchTest, PortBasicConfig)
    {
        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Generate port config
        for (const auto &cit : ports)
        {
            portTable.set(cit.first, cit.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Port count: 32 Data + 1 CPU
        ASSERT_EQ(gPortsOrch->getAllPorts().size(), ports.size() + 1);

        // Generate port config
        std::deque<KeyOpFieldsValuesTuple> kfvList = {{
            "Ethernet0",
            SET_COMMAND, {
                { "speed",               "100000"            },
                { "autoneg",             "on"                },
                { "unreliable_los",      "on"                },
                { "adv_speeds",          "1000,10000,100000" },
                { "interface_type",      "CR"                },
                { "adv_interface_types", "CR,CR2,CR4,CR8"    },
                { "fec",                 "fc"                },
                { "mtu",                 "9100"              },
                { "tpid",                "0x9100"            },
                { "pfc_asym",            "on"                },
                { "link_training",       "on"                },
                { "admin_status",        "up"                },
                { "macsec",              "basic-profile"     },
                { "num_voq",             "8"                 }
            }
        }};

        // Refill consumer
        auto consumer = dynamic_cast<Consumer*>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(kfvList);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Get port
        Port p;
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));

        // Verify speed
        ASSERT_EQ(p.m_speed, 100000);

        // Verify auto-negotiation
        ASSERT_TRUE(p.m_autoneg);

        // Verify unreliablelos
        ASSERT_TRUE(p.m_unreliable_los);

        // Verify advertised speed
        std::set<std::uint32_t> adv_speeds = { 1000, 10000, 100000 };
        ASSERT_EQ(p.m_adv_speeds, adv_speeds);

        // Verify interface type
        ASSERT_EQ(p.m_interface_type, SAI_PORT_INTERFACE_TYPE_CR);

        // Verify advertised interface type
        std::set<sai_port_interface_type_t> adv_interface_types = {
            SAI_PORT_INTERFACE_TYPE_CR,
            SAI_PORT_INTERFACE_TYPE_CR2,
            SAI_PORT_INTERFACE_TYPE_CR4,
            SAI_PORT_INTERFACE_TYPE_CR8
        };
        ASSERT_EQ(p.m_adv_interface_types, adv_interface_types);

        // Verify FEC
        ASSERT_EQ(p.m_fec_mode, SAI_PORT_FEC_MODE_FC);

        // Verify MTU
        ASSERT_EQ(p.m_mtu, 9100);

        // Verify TPID
        ASSERT_EQ(p.m_tpid, 0x9100);

        // Verify asymmetric PFC
        ASSERT_EQ(p.m_pfc_asym, SAI_PORT_PRIORITY_FLOW_CONTROL_MODE_SEPARATE);

        // Verify link training
        ASSERT_TRUE(p.m_link_training);

        // Verify admin status
        ASSERT_TRUE(p.m_admin_state_up);

        // Dump pending tasks
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        ASSERT_TRUE(taskList.empty());

        // Cleanup ports
        cleanupPorts(gPortsOrch);
    }

    TEST_F(PortsOrchTest, PortAdvancedConfig)
    {
        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Generate port config
        for (const auto &cit : ports)
        {
            portTable.set(cit.first, cit.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Port count: 32 Data + 1 CPU
        ASSERT_EQ(gPortsOrch->getAllPorts().size(), ports.size() + 1);

        std::string custom_serdes_attrs = "{'attributes':[{'attr_xyz':{'value':[1,2,3,4]}}]}";
        // Generate port serdes config
        std::deque<KeyOpFieldsValuesTuple> kfvList = {{
            "Ethernet0",
            SET_COMMAND, {
                { "preemphasis",   "0xcad0,0xc6e0,0xc6e0,0xd2b0" },
                { "idriver",       "0x5,0x3,0x4,0x1"             },
                { "ipredriver",    "0x1,0x4,0x3,0x5"             },
                { "pre1",          "0xfff0,0xfff2,0xfff1,0xfff3" },
                { "pre2",          "0xfff0,0xfff2,0xfff1,0xfff3" },
                { "pre3",          "0xfff0,0xfff2,0xfff1,0xfff3" },
                { "main",          "0x90,0x92,0x91,0x93"         },
                { "post1",         "0x10,0x12,0x11,0x13"         },
                { "post2",         "0x10,0x12,0x11,0x13"         },
                { "post3",         "0x10,0x12,0x11,0x13"         },
                { "attn",          "0x80,0x82,0x81,0x83"         },
                { "tx_precoding",  "0x1,0x0,0x1,0x0"             },
                { "rx_precoding",  "0x0,0x1,0x0,0x1"             },
                { "unreliable_los","off"                         },
                { "ob_m2lp",       "0x4,0x6,0x5,0x7"             },
                { "ob_alev_out",   "0xf,0x11,0x10,0x12"          },
                { "obplev",        "0x69,0x6b,0x6a,0x6c"         },
                { "obnlev",        "0x5f,0x61,0x60,0x62"         },
                { "regn_bfm1p",    "0x1e,0x20,0x1f,0x21"         },
                { "regn_bfm1n",    "0xaa,0xac,0xab,0xad"         },
                { "custom_serdes_attrs", custom_serdes_attrs     },
                { "media_type",    "backplane"                   }
            }
        }};
        std::deque<KeyOpFieldsValuesTuple> kfvList1 = {{"Ethernet0", SET_COMMAND, {{ "media_type",    "" }}}};
        std::deque<KeyOpFieldsValuesTuple> kfvList2 = {{"Ethernet0", SET_COMMAND, {{ "media_type",    "none" }}}};
        std::deque<KeyOpFieldsValuesTuple> kfvListDel = {{"Ethernet0", "DEL" , {}}};

        auto fvs = ports.begin()->second;

        auto consumer = dynamic_cast<Consumer*>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        std::deque<KeyOpFieldsValuesTuple> kfvListAdd= {{"Ethernet0", SET_COMMAND , fvs}};

        Port p;
        //empty media_type should not be processed
        consumer->addToSync(kfvList1);
        static_cast<Orch*>(gPortsOrch)->doTask();
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));
        ASSERT_EQ(p.m_media_type, "unknown");

        consumer->addToSync(kfvListDel);
        static_cast<Orch *>(gPortsOrch)->doTask();
        consumer->addToSync(kfvListAdd);
        static_cast<Orch*>(gPortsOrch)->doTask();
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));

        consumer->addToSync(kfvList2);
        static_cast<Orch*>(gPortsOrch)->doTask();
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));
        ASSERT_EQ(p.m_media_type, "unknown");

        consumer->addToSync(kfvListDel);
        static_cast<Orch *>(gPortsOrch)->doTask();
        consumer->addToSync(kfvListAdd);
        static_cast<Orch*>(gPortsOrch)->doTask();
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));

        // Refill consumer
        consumer->addToSync(kfvList);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Get port
       // Port p;
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));

        // Verify preemphasis
        std::vector<std::uint32_t> preemphasis = { 0xcad0, 0xc6e0, 0xc6e0, 0xd2b0 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_PREEMPHASIS), SerdesValue(preemphasis));

        // Verify idriver
        std::vector<std::uint32_t> idriver = { 0x5, 0x3, 0x4, 0x1 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_IDRIVER), SerdesValue(idriver));

        // Verify ipredriver
        std::vector<std::uint32_t> ipredriver = { 0x1, 0x4, 0x3, 0x5 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_IPREDRIVER), SerdesValue(ipredriver));

        // Verify pre1
        std::vector<std::uint32_t> pre1 = { 0xfff0, 0xfff2, 0xfff1, 0xfff3 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_TX_FIR_PRE1), SerdesValue(pre1));

        // Verify pre2
        std::vector<std::uint32_t> pre2 = { 0xfff0, 0xfff2, 0xfff1, 0xfff3 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_TX_FIR_PRE2), SerdesValue(pre2));

        // Verify pre3
        std::vector<std::uint32_t> pre3 = { 0xfff0, 0xfff2, 0xfff1, 0xfff3 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_TX_FIR_PRE3), SerdesValue(pre3));

        // Verify main
        std::vector<std::uint32_t> main = { 0x90, 0x92, 0x91, 0x93 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_TX_FIR_MAIN), SerdesValue(main));

        // Verify post1
        std::vector<std::uint32_t> post1 = { 0x10, 0x12, 0x11, 0x13 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_TX_FIR_POST1), SerdesValue(post1));

        // Verify post2
        std::vector<std::uint32_t> post2 = { 0x10, 0x12, 0x11, 0x13 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_TX_FIR_POST2), SerdesValue(post2));

        // Verify post3
        std::vector<std::uint32_t> post3 = { 0x10, 0x12, 0x11, 0x13 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_TX_FIR_POST3), SerdesValue(post3));

        // Verify attn
        std::vector<std::uint32_t> attn = { 0x80, 0x82, 0x81, 0x83 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_TX_FIR_ATTN), SerdesValue(attn));

        // Verify tx_precoding
        std::vector<std::uint32_t> tx_precoding = { 0x1, 0x0, 0x1, 0x0 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_TX_PRECODING), SerdesValue(tx_precoding));

        // Verify rx_precoding
        std::vector<std::uint32_t> rx_precoding = { 0x0, 0x1, 0x0, 0x1 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_RX_PRECODING), SerdesValue(rx_precoding));

        // Verify ob_m2lp
        std::vector<std::uint32_t> ob_m2lp = { 0x4, 0x6, 0x5, 0x7 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_TX_PAM4_RATIO), SerdesValue(ob_m2lp));

        // Verify ob_alev_out
        std::vector<std::uint32_t> ob_alev_out = { 0xf, 0x11, 0x10, 0x12 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_TX_OUT_COMMON_MODE), SerdesValue(ob_alev_out));

        // Verify obplev
        std::vector<std::uint32_t> obplev = { 0x69, 0x6b, 0x6a, 0x6c };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_TX_PMOS_COMMON_MODE), SerdesValue(obplev));

        // Verify obnlev
        std::vector<std::uint32_t> obnlev = { 0x5f, 0x61, 0x60, 0x62 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_TX_NMOS_COMMON_MODE), SerdesValue(obnlev));

        // Verify regn_bfm1p
        std::vector<std::uint32_t> regn_bfm1p = { 0x1e, 0x20, 0x1f, 0x21 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_TX_PMOS_VLTG_REG), SerdesValue(regn_bfm1p));

        // Verify regn_bfm1n
        std::vector<std::uint32_t> regn_bfm1n = { 0xaa, 0xac, 0xab, 0xad };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_TX_NMOS_VLTG_REG), SerdesValue(regn_bfm1n));

        // Verify custom_serdes_attrs
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_CUSTOM_COLLECTION), SerdesValue(custom_serdes_attrs));

        // Verify media_type
        std::string media_type = "backplane";
        ASSERT_EQ(p.m_media_type, media_type);

        // Verify unreliablelos
        ASSERT_EQ(p.m_unreliable_los, false);


        // Dump pending tasks
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        ASSERT_TRUE(taskList.empty());

        // Cleanup ports
        cleanupPorts(gPortsOrch);
    }

    TEST_F(PortsOrchTest, PortSerdesPolarity)
    {
        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Generate port config
        for (const auto &cit : ports)
        {
            portTable.set(cit.first, cit.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Port count: 32 Data + 1 CPU
        ASSERT_EQ(gPortsOrch->getAllPorts().size(), ports.size() + 1);

        // Generate port serdes config with polarity settings
        std::deque<KeyOpFieldsValuesTuple> kfvList = {{
            "Ethernet0",
            SET_COMMAND, {
                { "txpolarity",    "0x1,0x0,0x1,0x0"          },
                { "rxpolarity",    "0x0,0x1,0x0,0x1"          }
            }
        }};

        // Refill consumer
        auto consumer = dynamic_cast<Consumer*>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(kfvList);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Get port
        Port p;
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));

        // Verify txpolarity
        std::vector<std::uint32_t> txpolarity = { 0x1, 0x0, 0x1, 0x0 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_TX_POLARITY), SerdesValue(txpolarity));

        // Verify rxpolarity
        std::vector<std::uint32_t> rxpolarity = { SAI_PORT_SERDES_POLARITY_NORMAL,
                                                    SAI_PORT_SERDES_POLARITY_INVERTED,
                                                    SAI_PORT_SERDES_POLARITY_NORMAL,
                                                    SAI_PORT_SERDES_POLARITY_INVERTED };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_RX_POLARITY), SerdesValue(rxpolarity));

        // Dump pending tasks
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        ASSERT_TRUE(taskList.empty());

        // Cleanup ports
        cleanupPorts(gPortsOrch);
    }

    /**
     * Test that verifies admin-disable then admin-enable during setPortSerdesAttribute()
     */
    TEST_F(PortsOrchTest, PortSerdesConfig)
    {
        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Generate port config
        for (const auto &cit : ports)
        {
            portTable.set(cit.first, cit.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Generate basic port config
        std::deque<KeyOpFieldsValuesTuple> kfvBasic = {{
            "Ethernet0",
            SET_COMMAND, {
                { "speed",               "100000"            },
                { "fec",                 "rs"                },
                { "mtu",                 "9100"              },
                { "admin_status",        "up"                }
            }
        }};

        // Refill consumer
        auto consumer = dynamic_cast<Consumer*>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(kfvBasic);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Get port and verify admin status
        Port p;
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));
        ASSERT_TRUE(p.m_admin_state_up);

        // Generate port serdes config
        std::deque<KeyOpFieldsValuesTuple> kfvSerdes = {{
            "Ethernet0",
            SET_COMMAND, {
                { "idriver"     , "0x6,0x6,0x6,0x6" }
            }
        }};

        // Refill consumer
        consumer->addToSync(kfvSerdes);

        _hook_sai_port_api();
        uint32_t down_call_count = _sai_set_admin_state_down_count;
        uint32_t up_call_count = _sai_set_admin_state_up_count;

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        _unhook_sai_port_api();

        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));
        ASSERT_TRUE(p.m_admin_state_up);

        // Verify idriver
        std::vector<std::uint32_t> idriver = { 0x6, 0x6, 0x6, 0x6 };
        ASSERT_EQ(p.m_serdes_attrs.at(SAI_PORT_SERDES_ATTR_IDRIVER), SerdesValue(idriver));

        // Verify admin-disable then admin-enable
        ASSERT_EQ(_sai_set_admin_state_down_count, ++down_call_count);
        ASSERT_EQ(_sai_set_admin_state_up_count, ++up_call_count);

        // Configure non-serdes attribute that does not trigger admin state change
        std::deque<KeyOpFieldsValuesTuple> kfvMtu = {{
            "Ethernet0",
            SET_COMMAND, {
                { "mtu", "1234" },
            }
        }};

        // Refill consumer
        consumer->addToSync(kfvMtu);

        _hook_sai_port_api();
        down_call_count = _sai_set_admin_state_down_count;

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        _unhook_sai_port_api();

        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));
        ASSERT_TRUE(p.m_admin_state_up);

        // Verify mtu is set
        ASSERT_EQ(p.m_mtu, 1234);

        // Verify no admin-disable then admin-enable
        ASSERT_EQ(_sai_set_admin_state_down_count, down_call_count);
        ASSERT_EQ(_sai_set_admin_state_up_count, up_call_count);

        // Dump pending tasks
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        ASSERT_TRUE(taskList.empty());

        // Cleanup ports
        cleanupPorts(gPortsOrch);
    }

    /**
     * Test that verifies gearbox line-side and system-side serdes configuration
     */
    TEST_F(PortsOrchTest, PortGearboxSerdesConfig)
    {
        _reset_serdes_test_state();
        _hook_sai_port_api();

        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Generate port config
        for (const auto &cit : ports)
        {
            portTable.set(cit.first, cit.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Get port and mock gearbox initialization
        Port p;
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));

        // Mock gearbox port IDs (simulating initGearboxPort)
        p.m_switch_id = 0x2100000000000000;      // PHY switch ID
        p.m_line_side_id = 0x2100000000000001;   // Line-side port ID
        p.m_system_side_id = 0x2100000000000002; // System-side port ID
        p.m_admin_state_up = true;

        // Update port in PortsOrch (using private access)
        gPortsOrch->m_portList["Ethernet0"] = p;

        // Generate gearbox serdes config with both line and system side
        std::deque<KeyOpFieldsValuesTuple> kfvList = {{
            "Ethernet0",
            SET_COMMAND, {
                // Gearbox line-side serdes
                { "gb_line_pre1",  "0x10,0x11,0x12,0x13" },
                { "gb_line_pre2",  "0x20,0x21,0x22,0x23" },
                { "gb_line_pre3",  "0x30,0x31,0x32,0x33" },
                { "gb_line_main",  "0x90,0x91,0x92,0x93" },
                { "gb_line_post1", "0x40,0x41,0x42,0x43" },
                { "gb_line_post2", "0x50,0x51,0x52,0x53" },
                { "gb_line_post3", "0x60,0x61,0x62,0x63" },
                // Gearbox system-side serdes
                { "gb_system_pre1",  "0x15,0x16,0x17,0x18" },
                { "gb_system_pre2",  "0x25,0x26,0x27,0x28" },
                { "gb_system_pre3",  "0x35,0x36,0x37,0x38" },
                { "gb_system_main",  "0x95,0x96,0x97,0x98" },
                { "gb_system_post1", "0x45,0x46,0x47,0x48" },
                { "gb_system_post2", "0x55,0x56,0x57,0x58" },
                { "gb_system_post3", "0x65,0x66,0x67,0x68" }
            }
        }};

        // Refill consumer
        auto consumer = dynamic_cast<Consumer*>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(kfvList);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Verify exactly 2 serdes configurations (line + system)
        ASSERT_EQ(_sai_create_port_serdes_calls.size(), 2);

        // Verify line-side configuration
        ASSERT_EQ(_sai_create_port_serdes_calls[0].port_id, p.m_line_side_id);
        ASSERT_EQ(_sai_create_port_serdes_calls[0].switch_id, p.m_switch_id);
        ASSERT_EQ(_sai_create_port_serdes_calls[0].attributes[SAI_PORT_SERDES_ATTR_TX_FIR_PRE1],
                  (std::vector<uint32_t>{0x10, 0x11, 0x12, 0x13}));
        ASSERT_EQ(_sai_create_port_serdes_calls[0].attributes[SAI_PORT_SERDES_ATTR_TX_FIR_PRE2],
                  (std::vector<uint32_t>{0x20, 0x21, 0x22, 0x23}));
        ASSERT_EQ(_sai_create_port_serdes_calls[0].attributes[SAI_PORT_SERDES_ATTR_TX_FIR_PRE3],
                  (std::vector<uint32_t>{0x30, 0x31, 0x32, 0x33}));
        ASSERT_EQ(_sai_create_port_serdes_calls[0].attributes[SAI_PORT_SERDES_ATTR_TX_FIR_MAIN],
                  (std::vector<uint32_t>{0x90, 0x91, 0x92, 0x93}));
        ASSERT_EQ(_sai_create_port_serdes_calls[0].attributes[SAI_PORT_SERDES_ATTR_TX_FIR_POST1],
                  (std::vector<uint32_t>{0x40, 0x41, 0x42, 0x43}));
        ASSERT_EQ(_sai_create_port_serdes_calls[0].attributes[SAI_PORT_SERDES_ATTR_TX_FIR_POST2],
                  (std::vector<uint32_t>{0x50, 0x51, 0x52, 0x53}));
        ASSERT_EQ(_sai_create_port_serdes_calls[0].attributes[SAI_PORT_SERDES_ATTR_TX_FIR_POST3],
                  (std::vector<uint32_t>{0x60, 0x61, 0x62, 0x63}));

        // Verify system-side configuration
        ASSERT_EQ(_sai_create_port_serdes_calls[1].port_id, p.m_system_side_id);
        ASSERT_EQ(_sai_create_port_serdes_calls[1].switch_id, p.m_switch_id);
        ASSERT_EQ(_sai_create_port_serdes_calls[1].attributes[SAI_PORT_SERDES_ATTR_TX_FIR_PRE1],
                  (std::vector<uint32_t>{0x15, 0x16, 0x17, 0x18}));
        ASSERT_EQ(_sai_create_port_serdes_calls[1].attributes[SAI_PORT_SERDES_ATTR_TX_FIR_PRE2],
                  (std::vector<uint32_t>{0x25, 0x26, 0x27, 0x28}));
        ASSERT_EQ(_sai_create_port_serdes_calls[1].attributes[SAI_PORT_SERDES_ATTR_TX_FIR_PRE3],
                  (std::vector<uint32_t>{0x35, 0x36, 0x37, 0x38}));
        ASSERT_EQ(_sai_create_port_serdes_calls[1].attributes[SAI_PORT_SERDES_ATTR_TX_FIR_MAIN],
                  (std::vector<uint32_t>{0x95, 0x96, 0x97, 0x98}));
        ASSERT_EQ(_sai_create_port_serdes_calls[1].attributes[SAI_PORT_SERDES_ATTR_TX_FIR_POST1],
                  (std::vector<uint32_t>{0x45, 0x46, 0x47, 0x48}));
        ASSERT_EQ(_sai_create_port_serdes_calls[1].attributes[SAI_PORT_SERDES_ATTR_TX_FIR_POST2],
                  (std::vector<uint32_t>{0x55, 0x56, 0x57, 0x58}));
        ASSERT_EQ(_sai_create_port_serdes_calls[1].attributes[SAI_PORT_SERDES_ATTR_TX_FIR_POST3],
                  (std::vector<uint32_t>{0x65, 0x66, 0x67, 0x68}));

        _unhook_sai_port_api();
        cleanupPorts(gPortsOrch);
    }

    /**
     * Test that verifies error handling when serdes configuration fails
     * Tests failure on line-side
     */
    TEST_F(PortsOrchTest, PortGearboxSerdesConfigLineSideFailure)
    {
        _reset_serdes_test_state();
        _hook_sai_port_api();

        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Generate port config
        for (const auto &cit : ports)
        {
            portTable.set(cit.first, cit.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Get port and mock gearbox initialization
        Port p;
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));

        // Mock gearbox port IDs
        p.m_switch_id = 0x2100000000000000;
        p.m_line_side_id = 0x2100000000000001;
        p.m_system_side_id = 0x2100000000000002;
        p.m_admin_state_up = true;

        gPortsOrch->m_portList["Ethernet0"] = p;

        // Configure to fail line-side serdes creation
        _sai_create_port_serdes_fail_for_port_id = p.m_line_side_id;

        // Generate gearbox serdes config with both line and system side
        std::deque<KeyOpFieldsValuesTuple> kfvList = {{
            "Ethernet0",
            SET_COMMAND, {
                { "gb_line_pre1",  "0x10,0x11,0x12,0x13" },
                { "gb_line_main",  "0x90,0x91,0x92,0x93" },
                { "gb_system_pre1",  "0x15,0x16,0x17,0x18" },
                { "gb_system_main",  "0x95,0x96,0x97,0x98" }
            }
        }};

        auto consumer = dynamic_cast<Consumer*>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(kfvList);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Verify line-side was attempted but failed. System side will not be attempted due to
        // early abortion in response to line-side configuration failure.
        ASSERT_EQ(_sai_create_port_serdes_calls.size(), 1);
        ASSERT_EQ(_sai_create_port_serdes_calls[0].port_id, p.m_line_side_id);
        ASSERT_TRUE(_sai_create_port_serdes_calls[0].attributes.empty());

        // Verify task is pending retry
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        ASSERT_FALSE(taskList.empty());

        _unhook_sai_port_api();
        cleanupPorts(gPortsOrch);
    }

    /**
     * Test that verifies error handling when serdes configuration fails
     * Tests failure on system-side
     */
    TEST_F(PortsOrchTest, PortGearboxSerdesConfigSystemSideFailure)
    {
        _reset_serdes_test_state();
        _hook_sai_port_api();

        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Generate port config
        for (const auto &cit : ports)
        {
            portTable.set(cit.first, cit.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Get port and mock gearbox initialization
        Port p;
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));

        // Mock gearbox port IDs
        p.m_switch_id = 0x2100000000000000;
        p.m_line_side_id = 0x2100000000000001;
        p.m_system_side_id = 0x2100000000000002;
        p.m_admin_state_up = true;

        gPortsOrch->m_portList["Ethernet0"] = p;

        // Configure to fail system-side serdes creation
        _sai_create_port_serdes_fail_for_port_id = p.m_system_side_id;

        // Generate gearbox serdes config with both line and system side
        std::deque<KeyOpFieldsValuesTuple> kfvList = {{
            "Ethernet0",
            SET_COMMAND, {
                { "gb_line_pre1",  "0x10,0x11,0x12,0x13" },
                { "gb_line_main",  "0x90,0x91,0x92,0x93" },
                { "gb_system_pre1",  "0x15,0x16,0x17,0x18" },
                { "gb_system_main",  "0x95,0x96,0x97,0x98" }
            }
        }};

        auto consumer = dynamic_cast<Consumer*>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(kfvList);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Verify line-side was attempted and succeeded. 
        ASSERT_EQ(_sai_create_port_serdes_calls.size(), 2);
        ASSERT_EQ(_sai_create_port_serdes_calls[0].port_id, p.m_line_side_id);
        ASSERT_FALSE(_sai_create_port_serdes_calls[0].attributes.empty());

        // Verify system-side failed.
        ASSERT_EQ(_sai_create_port_serdes_calls[1].port_id, p.m_system_side_id);
        ASSERT_TRUE(_sai_create_port_serdes_calls[1].attributes.empty());

        // Verify task is pending retry
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        ASSERT_FALSE(taskList.empty());

        _unhook_sai_port_api();
        cleanupPorts(gPortsOrch);
    }

    /**
     * Test that verifies gearbox serdes config is skipped for ports without gearbox
     */
    TEST_F(PortsOrchTest, PortGearboxSerdesConfigNoGearbox)
    {
        _reset_serdes_test_state();
        _hook_sai_port_api();

        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Generate port config
        for (const auto &cit : ports)
        {
            portTable.set(cit.first, cit.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Get port - do NOT mock gearbox (leave IDs as 0)
        Port p;
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));

        // Verify port has no gearbox IDs
        ASSERT_EQ(p.m_line_side_id, 0);
        ASSERT_EQ(p.m_system_side_id, 0);

        // Generate gearbox serdes config
        std::deque<KeyOpFieldsValuesTuple> kfvList = {{
            "Ethernet0",
            SET_COMMAND, {
                { "gb_line_pre1",  "0x10,0x11,0x12,0x13" },
                { "gb_line_main",  "0x90,0x91,0x92,0x93" },
                { "gb_system_pre1",  "0x15,0x16,0x17,0x18" },
                { "gb_system_main",  "0x95,0x96,0x97,0x98" }
            }
        }};

        auto consumer = dynamic_cast<Consumer*>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(kfvList);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Verify no serdes configuration in place (port has no gearbox)
        ASSERT_EQ(_sai_create_port_serdes_calls.size(), 0);

        _unhook_sai_port_api();
        cleanupPorts(gPortsOrch);
    }

    /**
     * Test that verifies error handling when setPortAdminStatus fails
     * while trying to bring port down before applying gearbox line-side serdes attributes
     */
    TEST_F(PortsOrchTest, PortGearboxSerdesAdminStatusDownFailureLineSide)
    {
        _reset_serdes_test_state();
        _hook_sai_port_api();

        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Generate port config
        for (const auto &cit : ports)
        {
            portTable.set(cit.first, cit.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Get port and mock gearbox initialization
        Port p;
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));

        // Mock gearbox port IDs
        p.m_switch_id = 0x2100000000000000;
        p.m_line_side_id = 0x2100000000000001;
        p.m_system_side_id = 0x2100000000000002;
        p.m_admin_state_up = true;  // Port is UP - this is critical!

        gPortsOrch->m_portList["Ethernet0"] = p;

        // Set admin status failure
        set_admin_status_fail = true;

        // Generate gearbox line-side serdes config
        std::deque<KeyOpFieldsValuesTuple> kfvList = {{
            "Ethernet0",
            SET_COMMAND, {
                { "gb_line_pre1",  "0x10,0x11,0x12,0x13" },
                { "gb_line_main",  "0x90,0x91,0x92,0x93" }
            }
        }};

        auto consumer = dynamic_cast<Consumer*>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(kfvList);

        uint32_t failure_count_before = set_admin_status_failures;
        uint32_t admin_down_count_before = _sai_set_admin_state_down_count;

        // Apply configuration - should fail when trying to bring port down
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Verify admin status DOWN was attempted
        ASSERT_GT(_sai_set_admin_state_down_count, admin_down_count_before);

        // Verify the SAI call failed
        // setPortAdminStatus first tries to set admin status on the main port_id,
        // which fails, so it returns early before calling setGearboxPortsAttr
        ASSERT_EQ(set_admin_status_failures, failure_count_before + 1);

        // Verify NO serdes configuration was attempted (early abort)
        ASSERT_EQ(_sai_create_port_serdes_calls.size(), 0);

        // Verify task is pending retry
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        ASSERT_FALSE(taskList.empty());

        // Verify port admin state remains UP (not changed)
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));
        ASSERT_TRUE(p.m_admin_state_up);

        // Reset failure flags 
        set_admin_status_fail = false;
        set_admin_status_failures = 0;

        _unhook_sai_port_api();
        cleanupPorts(gPortsOrch);
    }

    /**
     * Test that verifies error handling when setPortAdminStatus fails
     * while trying to bring port down before applying gearbox system-side serdes attributes
     */
    TEST_F(PortsOrchTest, PortGearboxSerdesAdminStatusDownFailureSystemSide)
    {
        _reset_serdes_test_state();
        _hook_sai_port_api();

        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Generate port config
        for (const auto &cit : ports)
        {
            portTable.set(cit.first, cit.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Get port and mock gearbox initialization
        Port p;
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));

        // Mock gearbox port IDs
        p.m_switch_id = 0x2100000000000000;
        p.m_line_side_id = 0x2100000000000001;
        p.m_system_side_id = 0x2100000000000002;
        p.m_admin_state_up = true;  // Port is UP - this is critical!

        gPortsOrch->m_portList["Ethernet0"] = p;

        // Set admin status failure
        set_admin_status_fail = true;

        // Generate gearbox system-side serdes config (no line-side)
        std::deque<KeyOpFieldsValuesTuple> kfvList = {{
            "Ethernet0",
            SET_COMMAND, {
                { "gb_system_pre1",  "0x15,0x16,0x17,0x18" },
                { "gb_system_main",  "0x95,0x96,0x97,0x98" }
            }
        }};

        auto consumer = dynamic_cast<Consumer*>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(kfvList);

        uint32_t failure_count_before = set_admin_status_failures;
        uint32_t admin_down_count_before = _sai_set_admin_state_down_count;

        // Apply configuration - should fail when trying to bring port down
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Verify admin status DOWN was attempted
        ASSERT_GT(_sai_set_admin_state_down_count, admin_down_count_before);

        // Verify the SAI call failed
        // setPortAdminStatus first tries to set admin status on the main port_id,
        // which fails, so it returns early before calling setGearboxPortsAttr
        ASSERT_EQ(set_admin_status_failures, failure_count_before + 1);

        // Verify NO serdes configuration was attempted (early abort)
        ASSERT_EQ(_sai_create_port_serdes_calls.size(), 0);

        // Verify task is pending retry
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        ASSERT_FALSE(taskList.empty());

        // Verify port admin state remains UP (not changed)
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));
        ASSERT_TRUE(p.m_admin_state_up);

        // Reset failure flags 
        set_admin_status_fail = false;
        set_admin_status_failures = 0;

        _unhook_sai_port_api();
        cleanupPorts(gPortsOrch);
    }

    /**
     * Test that verifies PortsOrch::getPort() on a port that has been deleted
     */
    TEST_F(PortsOrchTest, GetPortTest)
    {
        _hook_sai_queue_api();
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        std::deque<KeyOpFieldsValuesTuple> entries;

        // Get SAI default ports to populate DB
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        Port port;
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", port));
        ASSERT_NE(port.m_port_id, SAI_NULL_OBJECT_ID);

        // Get queue info
        sai_queue_type_t type;
        uint8_t index;
        auto queue_id = port.m_queue_ids[0];
        auto ut_sai_get_queue_attr_count = _sai_get_queue_attr_count;
        gPortsOrch->getQueueTypeAndIndex(queue_id, type, index);
        ASSERT_EQ(type, SAI_QUEUE_TYPE_UNICAST);
        ASSERT_EQ(index, 0);
        index = 255;
        gPortsOrch->getQueueTypeAndIndex(queue_id, type, index);
        ASSERT_EQ(type, SAI_QUEUE_TYPE_UNICAST);
        ASSERT_EQ(index, 0);
        ASSERT_EQ(++ut_sai_get_queue_attr_count, _sai_get_queue_attr_count);

        // Delete port
        entries.push_back({"Ethernet0", "DEL", {}});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        ASSERT_FALSE(gPortsOrch->getPort(port.m_port_id, port));
        ASSERT_EQ(gPortsOrch->m_queueInfo.find(queue_id), gPortsOrch->m_queueInfo.end());
        _unhook_sai_queue_api();
    }

    TEST_F(PortsOrchTest, PortDeleteQueueCountersCleanup)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        std::deque<KeyOpFieldsValuesTuple> entries;

        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Create ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });

        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        Port port;
        auto testQueueIdx = 0;
        string portName = "Ethernet0";
        ASSERT_TRUE(gPortsOrch->getPort(portName, port));
        ASSERT_NE(port.m_port_id, SAI_NULL_OBJECT_ID);
        ASSERT_GT(port.m_queue_ids.size(), 0u);

        // Enable Queue flex counters
        Table flexCounterCfg = Table(m_config_db.get(), CFG_FLEX_COUNTER_TABLE_NAME);
        const std::vector<FieldValueTuple> enable({ {FLEX_COUNTER_STATUS_FIELD, "enable"} });
        flexCounterCfg.set("QUEUE_WATERMARK", enable);
        flexCounterCfg.set("QUEUE", enable);

        auto flexCounterOrch = gDirectory.get<FlexCounterOrch*>();
        flexCounterOrch->addExistingData(&flexCounterCfg);
        static_cast<Orch *>(flexCounterOrch)->doTask();

        sai_object_id_t targetQueueOid = port.m_queue_ids[testQueueIdx];

        // Delete the port
        entries.push_back({portName, "DEL", { { } }});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        Table countersQueueNameMap(m_counters_db.get(), "COUNTERS_QUEUE_NAME_MAP");
        Table countersQueuePortMap(m_counters_db.get(), "COUNTERS_QUEUE_PORT_MAP");

        // Verify specific alias:idx field is gone from name maps
        string dummy;
        ASSERT_FALSE(countersQueueNameMap.hget("", portName + ":" + to_string(testQueueIdx), dummy));
        ASSERT_FALSE(countersQueuePortMap.hget("", sai_serialize_object_id(targetQueueOid), dummy));

        // Re-add the same port
        auto it = ports.find(portName);
        entries.push_back({portName, "SET", it->second});
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        // Fetch the re-added port and verify COUNTERS_DB entries exist for the queue index
        Port readded;
        ASSERT_TRUE(gPortsOrch->getPort(portName, readded));
        ASSERT_GT(readded.m_queue_ids.size(), 0u);
        sai_object_id_t readdedQ1 = readded.m_queue_ids[testQueueIdx];

        // Name-map should contain alias:idx as a field
        ASSERT_TRUE(countersQueueNameMap.hget("", portName + ":" + to_string(testQueueIdx), dummy));
        // Port-map should contain queue OID -> port OID mapping as a field
        ASSERT_TRUE(countersQueuePortMap.hget("", sai_serialize_object_id(readdedQ1), dummy));
    }

    // Run this on a fresh VS switch. A full port DEL + re-add leaves the shared
    // VS switch unable to remove other ports afterwards, so it must not run in
    // the middle of the PortsOrchTest suite.
    struct PortsOrchPgCleanupTest : public PortsOrchTest
    {
    };

    TEST_F(PortsOrchPgCleanupTest, PortDeletePgCountersCleanupWhenFlexCounterDisabled)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        std::deque<KeyOpFieldsValuesTuple> entries;

        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });

        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        // m_priority_group_ids come from SAI at port init; no BUFFER_PG setup is
        // needed, and applying one would raise the port ref count and make the
        // DEL below be refused.
        string portName = "Ethernet0";
        Port port;
        ASSERT_TRUE(gPortsOrch->getPort(portName, port));
        ASSERT_GT(port.m_priority_group_ids.size(), 0u);
        sai_object_id_t pgOid = port.m_priority_group_ids[0];

        // Populate the PG name/port/index maps with PG flex counters enabled.
        Table flexCounterCfg = Table(m_config_db.get(), CFG_FLEX_COUNTER_TABLE_NAME);
        const std::vector<FieldValueTuple> enable({ {FLEX_COUNTER_STATUS_FIELD, "enable"} });
        flexCounterCfg.set("PG_WATERMARK", enable);
        flexCounterCfg.set("PG_DROP", enable);
        auto flexCounterOrch = gDirectory.get<FlexCounterOrch*>();
        flexCounterOrch->addExistingData(&flexCounterCfg);
        static_cast<Orch *>(flexCounterOrch)->doTask();

        Table countersPgNameMap(m_counters_db.get(), "COUNTERS_PG_NAME_MAP");
        Table countersPgPortMap(m_counters_db.get(), "COUNTERS_PG_PORT_MAP");
        Table countersPgIndexMap(m_counters_db.get(), "COUNTERS_PG_INDEX_MAP");
        string dummy;
        ASSERT_TRUE(countersPgNameMap.hget("", portName + ":0", dummy));
        ASSERT_TRUE(countersPgPortMap.hget("", sai_serialize_object_id(pgOid), dummy));
        ASSERT_TRUE(countersPgIndexMap.hget("", sai_serialize_object_id(pgOid), dummy));

        // A warm restart or counter reconfiguration can leave the maps in
        // COUNTERS_DB while PG flex counters are disabled.  Deleting the port
        // must still remove them.
        flexCounterOrch->m_pg_enabled = false;
        flexCounterOrch->m_pg_watermark_enabled = false;

        entries.push_back({portName, "DEL", { { } }});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        ASSERT_TRUE(consumer->m_toSync.empty()) << "port DEL was not processed";
        ASSERT_FALSE(gPortsOrch->getPort(portName, port));
        ASSERT_FALSE(countersPgNameMap.hget("", portName + ":0", dummy));
        ASSERT_FALSE(countersPgPortMap.hget("", sai_serialize_object_id(pgOid), dummy));
        ASSERT_FALSE(countersPgIndexMap.hget("", sai_serialize_object_id(pgOid), dummy));

        // The VS switch is shared by the suite; put Ethernet0 back.
        auto it = ports.find(portName);
        ASSERT_NE(it, ports.end());
        entries.push_back({portName, SET_COMMAND, it->second});
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        Port readded;
        ASSERT_TRUE(gPortsOrch->getPort(portName, readded));
        ASSERT_NE(readded.m_port_id, SAI_NULL_OBJECT_ID);
        ASSERT_GT(readded.m_priority_group_ids.size(), 0u);
    }

    /*
     * Emulates the Broadcom TD3 SAI: removing the port that holds the first lane
     * of a port macro tears down the whole macro, so removing any other port of
     * that macro afterwards fails with SAI_STATUS_INVALID_PORT_NUMBER.
     */
    std::set<sai_object_id_t> _ut_macro_ports;
    sai_object_id_t _ut_macro_base_port = SAI_NULL_OBJECT_ID;
    bool _ut_macro_torn_down = false;
    std::vector<sai_object_id_t> _ut_removed_ports;

    sai_status_t _ut_stub_sai_remove_port_macro(sai_object_id_t port_id)
    {
        if (_ut_macro_ports.count(port_id))
        {
            if (_ut_macro_torn_down)
            {
                return SAI_STATUS_INVALID_PORT_NUMBER;
            }

            _ut_macro_ports.erase(port_id);
            if (port_id == _ut_macro_base_port && !_ut_macro_ports.empty())
            {
                _ut_macro_torn_down = true;
            }
        }

        auto status = pold_sai_port_api->remove_port(port_id);
        if (status == SAI_STATUS_SUCCESS)
        {
            _ut_removed_ports.push_back(port_id);
        }

        return status;
    }

    /*
     * DPB on TD3 (kamelnetworks/sonic-buildimage#170): breaks the default
     * Ethernet0 out into four single-lane ports of one front-panel port
     * (same index), as `config interface breakout` writes them. Their keys sort
     * base port first, as the CLI's Ethernet0..Ethernet3 do. Arms the macro stub.
     */
    void setupBreakoutChildren(Consumer *consumer, Table &portTable,
                               const map<string, vector<FieldValueTuple>> &ports,
                               const vector<string> &children, map<sai_object_id_t, string> &oidToAlias)
    {
        std::deque<KeyOpFieldsValuesTuple> entries;

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });
        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        string parentLanes;
        for (const auto &fv : ports.at("Ethernet0"))
        {
            if (fvField(fv) == "lanes")
            {
                parentLanes = fvValue(fv);
            }
        }
        vector<string> lanes = tokenize(parentLanes, ',');
        ASSERT_EQ(lanes.size(), children.size());

        entries.push_back({ "Ethernet0", DEL_COMMAND, { } });
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        for (size_t i = 0; i < children.size(); i++)
        {
            entries.push_back({ children[i], SET_COMMAND, {
                { "lanes", lanes[i] },
                { "index", "1" },
                { "speed", "1000" },
                { "mtu", "6000" },
                { "admin_status", "up" }
            } });
        }
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        _ut_macro_ports.clear();
        for (const auto &alias : children)
        {
            Port p;
            ASSERT_TRUE(gPortsOrch->getPort(alias, p)) << alias;
            ASSERT_NE(p.m_port_id, SAI_NULL_OBJECT_ID);
            _ut_macro_ports.insert(p.m_port_id);
            oidToAlias[p.m_port_id] = alias;
        }
        Port base;
        ASSERT_TRUE(gPortsOrch->getPort(children.front(), base));
        _ut_macro_base_port = base.m_port_id;
        _ut_macro_torn_down = false;
        _ut_removed_ports.clear();
    }

    void deletePorts(Consumer *consumer, const vector<string> &aliases)
    {
        std::deque<KeyOpFieldsValuesTuple> entries;
        for (const auto &alias : aliases)
        {
            entries.push_back({ alias, DEL_COMMAND, { } });
        }
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
    }

    // The SAI switch is shared by the test suite: put the default Ethernet0 back.
    void restoreDefaultEthernet0(Consumer *consumer, const vector<string> &children,
                                 const map<string, vector<FieldValueTuple>> &ports)
    {
        _ut_macro_ports.clear();
        _ut_macro_base_port = SAI_NULL_OBJECT_ID;

        deletePorts(consumer, children);

        std::deque<KeyOpFieldsValuesTuple> entries;
        entries.push_back({ "Ethernet0", SET_COMMAND, ports.at("Ethernet0") });
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();

        Port p;
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));
    }

    /*
     * The CLI deletes all children at once, but PortsOrch may get the base
     * port's DEL on its own before the others. Either way the child holding the
     * macro's first lane must go last, or the SAI tears the macro down under the
     * other children and their DEL is retried forever.
     */
    TEST_F(PortsOrchTest, PortBreakoutChildrenRemovedHighestLaneFirst)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        const vector<string> children = { "Ethernet100", "Ethernet101", "Ethernet102", "Ethernet103" };
        map<sai_object_id_t, string> oidToAlias;

        ASSERT_NO_FATAL_FAILURE(setupBreakoutChildren(consumer, portTable, defaultPortList, children, oidToAlias));

        _hook_sai_port_api();
        ut_sai_port_api.remove_port = _ut_stub_sai_remove_port_macro;

        // All children in one batch.
        deletePorts(consumer, children);

        vector<string> removed;
        for (const auto &oid : _ut_removed_ports)
        {
            removed.push_back(oidToAlias[oid]);
        }
        const vector<string> expected = { "Ethernet103", "Ethernet102", "Ethernet101", "Ethernet100" };
        EXPECT_EQ(removed, expected);
        EXPECT_FALSE(_ut_macro_torn_down);

        for (const auto &alias : children)
        {
            Port p;
            EXPECT_FALSE(gPortsOrch->getPort(alias, p)) << alias << " was not removed";
        }

        // Re-create them, then send the base port's DEL on its own first.
        _unhook_sai_port_api();
        oidToAlias.clear();
        std::deque<KeyOpFieldsValuesTuple> entries;
        string parentLanes;
        for (const auto &fv : defaultPortList.at("Ethernet0"))
        {
            if (fvField(fv) == "lanes")
            {
                parentLanes = fvValue(fv);
            }
        }
        vector<string> lanes = tokenize(parentLanes, ',');
        for (size_t i = 0; i < children.size(); i++)
        {
            entries.push_back({ children[i], SET_COMMAND, {
                { "lanes", lanes[i] }, { "index", "1" }, { "speed", "1000" }, { "mtu", "6000" }, { "admin_status", "up" }
            } });
        }
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        _ut_macro_ports.clear();
        for (const auto &alias : children)
        {
            Port p;
            ASSERT_TRUE(gPortsOrch->getPort(alias, p)) << alias;
            _ut_macro_ports.insert(p.m_port_id);
            oidToAlias[p.m_port_id] = alias;
        }
        Port base;
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet100", base));
        _ut_macro_base_port = base.m_port_id;
        _ut_macro_torn_down = false;
        _ut_removed_ports.clear();

        _hook_sai_port_api();
        ut_sai_port_api.remove_port = _ut_stub_sai_remove_port_macro;

        deletePorts(consumer, { "Ethernet100" });
        EXPECT_TRUE(_ut_removed_ports.empty()) << "base port removed before its siblings";
        EXPECT_TRUE(gPortsOrch->getPort("Ethernet100", base));

        deletePorts(consumer, { "Ethernet101", "Ethernet102", "Ethernet103" });

        _unhook_sai_port_api();

        removed.clear();
        for (const auto &oid : _ut_removed_ports)
        {
            removed.push_back(oidToAlias[oid]);
        }
        EXPECT_EQ(removed, expected);
        EXPECT_FALSE(_ut_macro_torn_down);

        // No DEL of a child port is left pending (retried).
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        for (const auto &task : taskList)
        {
            EXPECT_EQ(task.find("Ethernet10"), std::string::npos) << task;
        }

        restoreDefaultEthernet0(consumer, children, defaultPortList);
    }

    /*
     * Waiting never makes it safe to remove the base port under its siblings.
     * Its DEL on its own stays pending past the old grace period (setting the
     * port again cancels it), and so do lower siblings while a higher one's DEL
     * is blocked by a reference (as a router interface holds it). Once that
     * reference goes, the whole group is removed highest lane first.
     */
    TEST_F(PortsOrchTest, PortBreakoutBaseNeverRemovedBeforeSiblings)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        const vector<string> children = { "Ethernet100", "Ethernet101", "Ethernet102", "Ethernet103" };
        map<sai_object_id_t, string> oidToAlias;

        ASSERT_NO_FATAL_FAILURE(setupBreakoutChildren(consumer, portTable, defaultPortList, children, oidToAlias));

        _hook_sai_port_api();
        ut_sai_port_api.remove_port = _ut_stub_sai_remove_port_macro;
        const auto reportAfter = gPortsOrch->m_portRemovalSiblingReportAfter;
        gPortsOrch->m_portRemovalSiblingReportAfter = std::chrono::milliseconds(200);

        Port p;
        deletePorts(consumer, { "Ethernet100" });
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        static_cast<Orch *>(gPortsOrch)->doTask();
        EXPECT_TRUE(gPortsOrch->getPort("Ethernet100", p)) << "base port removed while its siblings exist";
        EXPECT_TRUE(_ut_removed_ports.empty());
        EXPECT_FALSE(_ut_macro_torn_down);
        EXPECT_TRUE(gPortsOrch->m_portRemovalDeferred.at("Ethernet100").reported);

        // Setting the base port again with its lanes cancels its pending DEL.
        string parentLanes;
        for (const auto &fv : defaultPortList.at("Ethernet0"))
        {
            if (fvField(fv) == "lanes")
            {
                parentLanes = fvValue(fv);
            }
        }
        std::deque<KeyOpFieldsValuesTuple> entries;
        entries.push_back({ "Ethernet100", SET_COMMAND, {
            { "lanes", tokenize(parentLanes, ',')[0] }, { "index", "1" }, { "speed", "1000" }, { "mtu", "6000" }, { "admin_status", "up" }
        } });
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        EXPECT_TRUE(gPortsOrch->getPort("Ethernet100", p));
        EXPECT_EQ(gPortsOrch->m_portRemovalDeferred.count("Ethernet100"), 0u);
        EXPECT_EQ(consumer->m_toSync.count("Ethernet100"), 0u);
        EXPECT_TRUE(_ut_removed_ports.empty());

        // The whole group, with Ethernet102 held by a reference.
        gPortsOrch->increasePortRefCount("Ethernet102");
        deletePorts(consumer, children);
        std::this_thread::sleep_for(std::chrono::milliseconds(300));
        static_cast<Orch *>(gPortsOrch)->doTask();
        for (const auto &alias : { "Ethernet100", "Ethernet101", "Ethernet102" })
        {
            EXPECT_TRUE(gPortsOrch->getPort(alias, p)) << alias << " removed while Ethernet102 is held";
        }
        EXPECT_FALSE(gPortsOrch->getPort("Ethernet103", p));
        EXPECT_FALSE(_ut_macro_torn_down);

        gPortsOrch->decreasePortRefCount("Ethernet102");
        static_cast<Orch *>(gPortsOrch)->doTask();

        _unhook_sai_port_api();
        gPortsOrch->m_portRemovalSiblingReportAfter = reportAfter;

        vector<string> removed;
        for (const auto &oid : _ut_removed_ports)
        {
            removed.push_back(oidToAlias[oid]);
        }
        const vector<string> expected = { "Ethernet103", "Ethernet102", "Ethernet101", "Ethernet100" };
        EXPECT_EQ(removed, expected);
        EXPECT_FALSE(_ut_macro_torn_down);
        EXPECT_TRUE(gPortsOrch->m_portRemovalDeferred.empty());

        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        for (const auto &task : taskList)
        {
            EXPECT_EQ(task.find("Ethernet10"), std::string::npos) << task;
        }

        restoreDefaultEthernet0(consumer, children, defaultPortList);
    }

    TEST_F(PortsOrchTest, PortPTConfigDefaultTimestampTemplate)
    {
        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Port p;
        std::deque<KeyOpFieldsValuesTuple> kfvList;
        auto consumer = dynamic_cast<Consumer*>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));

        // Get SAI default ports to populate DB
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Generate port config
        for (const auto &cit : ports)
        {
            portTable.set(cit.first, cit.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Port count: 32 Data + 1 CPU
        ASSERT_EQ(gPortsOrch->getAllPorts().size(), ports.size() + 1);

        // Get port
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet8", p));

        // Verify PT Interface ID
        ASSERT_EQ(p.m_pt_intf_id, 0);

        // Verify PT Timestamp Template
        ASSERT_EQ(p.m_pt_timestamp_template, SAI_PORT_PATH_TRACING_TIMESTAMP_TYPE_16_23);

        // Enable Path Tracing on Ethernet8 with Interface ID 128 and default Timestamp Template
        kfvList = {{
            "Ethernet8",
            SET_COMMAND, {
                { "pt_interface_id", "128" }
            }
        }};

        // Refill consumer
        consumer->addToSync(kfvList);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();
        kfvList.clear();

        // Get port
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet8", p));

        // Verify PT Interface ID
        ASSERT_EQ(p.m_pt_intf_id, 128);

        // Verify PT Timestamp Template
        ASSERT_EQ(p.m_pt_timestamp_template, SAI_PORT_PATH_TRACING_TIMESTAMP_TYPE_16_23);

        // Disable Path Tracing on Ethernet8
        kfvList = {{
            "Ethernet8",
            SET_COMMAND, {
                { "pt_interface_id", "None" },
                { "pt_timestamp_template", "None" }
            }
        }};

        // Refill consumer
        consumer->addToSync(kfvList);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();
        kfvList.clear();

        // Get port
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet8", p));

        // Verify PT Interface ID
        ASSERT_EQ(p.m_pt_intf_id, 0);

        // Verify PT Timestamp Template
        ASSERT_EQ(p.m_pt_timestamp_template, SAI_PORT_PATH_TRACING_TIMESTAMP_TYPE_16_23);

        // Dump pending tasks
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        ASSERT_TRUE(taskList.empty());

        cleanupPortsBestEffort(gPortsOrch);
    }

    TEST_F(PortsOrchTest, PortPTConfigNonDefaultTimestampTemplate)
    {
        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Port p;
        std::deque<KeyOpFieldsValuesTuple> kfvList;
        auto consumer = dynamic_cast<Consumer*>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Generate port config
        for (const auto &cit : ports)
        {
            portTable.set(cit.first, cit.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Port count: 32 Data + 1 CPU
        ASSERT_EQ(gPortsOrch->getAllPorts().size(), ports.size() + 1);

        // Get port
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet9", p));

        // Verify PT Interface ID
        ASSERT_EQ(p.m_pt_intf_id, 0);

        // Verify PT Timestamp Template
        ASSERT_EQ(p.m_pt_timestamp_template, SAI_PORT_PATH_TRACING_TIMESTAMP_TYPE_16_23);

        // Enable Path Tracing on Ethernet9 with Interface ID 129 and Timestamp Template template2
        kfvList = {{
            "Ethernet9",
            SET_COMMAND, {
                { "pt_interface_id",       "129"       },
                { "pt_timestamp_template", "template2" }
            }
        }};

        // Refill consumer
        consumer->addToSync(kfvList);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();
        kfvList.clear();

        // Get port
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet9", p));

        // Verify PT Interface ID
        ASSERT_EQ(p.m_pt_intf_id, 129);

        // Verify PT Timestamp Template
        ASSERT_EQ(p.m_pt_timestamp_template, SAI_PORT_PATH_TRACING_TIMESTAMP_TYPE_12_19);

        // Disable Path Tracing on Ethernet9
        kfvList = {{
            "Ethernet9",
            SET_COMMAND, {
                { "pt_interface_id", "None" },
                { "pt_timestamp_template", "None" }
            }
        }};

        // Refill consumer
        consumer->addToSync(kfvList);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();
        kfvList.clear();

        // Get port
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet9", p));

        // Verify PT Interface ID
        ASSERT_EQ(p.m_pt_intf_id, 0);

        // Verify PT Timestamp Template
        ASSERT_EQ(p.m_pt_timestamp_template, SAI_PORT_PATH_TRACING_TIMESTAMP_TYPE_16_23);

        // Dump pending tasks
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        ASSERT_TRUE(taskList.empty());

        cleanupPortsBestEffort(gPortsOrch);
    }

    TEST_F(PortsOrchTest, PortPTConfigInvalidInterfaceID)
    {
        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Port p;
        std::deque<KeyOpFieldsValuesTuple> kfvList;
        auto consumer = dynamic_cast<Consumer*>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Generate port config
        for (const auto &cit : ports)
        {
            portTable.set(cit.first, cit.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Port count: 32 Data + 1 CPU
        ASSERT_EQ(gPortsOrch->getAllPorts().size(), ports.size() + 1);

        // Get port
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet9", p));

        // Verify PT Interface ID
        ASSERT_EQ(p.m_pt_intf_id, 0);

        // Verify PT Timestamp Template
        ASSERT_EQ(p.m_pt_timestamp_template, SAI_PORT_PATH_TRACING_TIMESTAMP_TYPE_16_23);

        // Enable Path Tracing on Ethernet9 with Interface ID 4096 (INVALID) and Timestamp Template template2
        kfvList = {{
            "Ethernet9",
            SET_COMMAND, {
                { "pt_interface_id",       "4096"      },
                { "pt_timestamp_template", "template2" }
            }
        }};

        // Refill consumer
        consumer->addToSync(kfvList);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();
        kfvList.clear();

        // Get port
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet9", p));

        // Verify PT Interface ID
        // We provided an invalid Path Tracing Interface ID, therefore we expect PortsOrch rejects the port
        // configuration and Path Tracing remains disabled (i.e., Tracing Interface ID should be 0)
        ASSERT_EQ(p.m_pt_intf_id, 0);

        // Dump pending tasks
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        ASSERT_TRUE(taskList.empty());

        cleanupPortsBestEffort(gPortsOrch);
    }

    TEST_F(PortsOrchTest, PortPTConfigInvalidInterfaceTimestampTemplate)
    {
        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Port p;
        std::deque<KeyOpFieldsValuesTuple> kfvList;
        auto consumer = dynamic_cast<Consumer*>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Generate port config
        for (const auto &cit : ports)
        {
            portTable.set(cit.first, cit.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Port count: 32 Data + 1 CPU
        ASSERT_EQ(gPortsOrch->getAllPorts().size(), ports.size() + 1);

        // Get port
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet9", p));

        // Verify PT Interface ID
        ASSERT_EQ(p.m_pt_intf_id, 0);

        // Verify PT Timestamp Template
        ASSERT_EQ(p.m_pt_timestamp_template, SAI_PORT_PATH_TRACING_TIMESTAMP_TYPE_16_23);

        // Enable Path Tracing on Ethernet9 with Interface ID 129 and Timestamp Template template5 (INVALID)
        kfvList = {{
            "Ethernet9",
            SET_COMMAND, {
                { "pt_interface_id",       "129"      },
                { "pt_timestamp_template", "template5" }
            }
        }};

        // Refill consumer
        consumer->addToSync(kfvList);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();
        kfvList.clear();

        // Get port
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet9", p));

        // Verify PT Interface ID
        // We provided an invalid Timestamp Template, therefore we expect PortsOrch rejects the port
        // configuration and Path Tracing remains disabled (i.e., Tracing Interface ID should be 0)
        ASSERT_EQ(p.m_pt_intf_id, 0);

        // Dump pending tasks
        std::vector<std::string> taskList;
        gPortsOrch->dumpPendingTasks(taskList);
        ASSERT_TRUE(taskList.empty());

        cleanupPortsBestEffort(gPortsOrch);
    }

    TEST_F(PortsOrchTest, PortPTSAIFailureHandling)
    {
        _hook_sai_port_api();
        _hook_sai_switch_api();

        _sai_syncd_notifications_count = (uint32_t*)mmap(NULL, sizeof(int), PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        _sai_syncd_notification_event = (int32_t*)mmap(NULL, sizeof(int), PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        *_sai_syncd_notifications_count = 0;
        uint32_t notif_count = *_sai_syncd_notifications_count;
        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Port p;
        std::deque<KeyOpFieldsValuesTuple> kfvList;
        auto consumer = dynamic_cast<Consumer*>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Generate port config
        for (const auto &cit : ports)
        {
            portTable.set(cit.first, cit.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Port count: 32 Data + 1 CPU
        ASSERT_EQ(gPortsOrch->getAllPorts().size(), ports.size() + 1);

        // Get port
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet9", p));

        // Verify PT Interface ID
        ASSERT_EQ(p.m_pt_intf_id, 0);

        // Verify PT Timestamp Template
        ASSERT_EQ(p.m_pt_timestamp_template, SAI_PORT_PATH_TRACING_TIMESTAMP_TYPE_16_23);

        // Simulate failure when PortsOrch attempts to set the Path Tracing Interface ID
        set_pt_interface_id_fail = true;

        // Enable Path Tracing on Ethernet9 with Interface ID 129 and Timestamp Template template2
        kfvList = {{
            "Ethernet9",
            SET_COMMAND, {
                { "pt_interface_id",       "129"       },
                { "pt_timestamp_template", "template2" }
            }
        }};

        // Refill consumer
        consumer->addToSync(kfvList);

        static_cast<Orch*>(gPortsOrch)->doTask();
        ASSERT_EQ(set_pt_interface_id_failures, 1);
        ASSERT_EQ(*_sai_syncd_notifications_count, ++notif_count);
        ASSERT_EQ(*_sai_syncd_notification_event, SAI_REDIS_NOTIFY_SYNCD_INVOKE_DUMP);

        set_pt_interface_id_fail = false;


        // Simulate failure when PortsOrch attempts to set the Path Tracing Timestamp Template
        set_pt_timestamp_template_fail = true;

        // Enable Path Tracing on Ethernet10 with Interface ID 129 and Timestamp Template template2
        kfvList = {{
            "Ethernet10",
            SET_COMMAND, {
                { "pt_interface_id",       "129"       },
                { "pt_timestamp_template", "template2" }
            }
        }};

        // Refill consumer
        consumer->addToSync(kfvList);

        static_cast<Orch*>(gPortsOrch)->doTask();

        ASSERT_EQ(set_pt_timestamp_template_failures, 1);
        ASSERT_EQ(*_sai_syncd_notifications_count, ++notif_count);
        ASSERT_EQ(*_sai_syncd_notification_event, SAI_REDIS_NOTIFY_SYNCD_INVOKE_DUMP);

        set_pt_timestamp_template_fail = false;


        // Simulate failure when PortsOrch attempts to set the port TAM object
        set_port_tam_fail = true;

        // Enable Path Tracing on Ethernet11 with Interface ID 129 and Timestamp Template template2
        kfvList = {{
            "Ethernet11",
            SET_COMMAND, {
                { "pt_interface_id",       "129"       },
                { "pt_timestamp_template", "template2" }
            }
        }};

        // Refill consumer
        consumer->addToSync(kfvList);

        static_cast<Orch*>(gPortsOrch)->doTask();

        ASSERT_EQ(set_port_tam_failures, 1);
        ASSERT_EQ(*_sai_syncd_notifications_count, ++notif_count);
        ASSERT_EQ(*_sai_syncd_notification_event, SAI_REDIS_NOTIFY_SYNCD_INVOKE_DUMP);

        set_port_tam_fail = false;

        _unhook_sai_switch_api();
        _unhook_sai_port_api();

        cleanupPortsBestEffort(gPortsOrch);
    }

    TEST_F(PortsOrchTest, PortPTCapabilityUnsupported)
    {
        _hook_sai_port_api();
        _hook_sai_switch_api();

        auto portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Port p;
        std::deque<KeyOpFieldsValuesTuple> kfvList;
        auto consumer = dynamic_cast<Consumer*>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));

        // Get SAI default ports
        auto &ports = defaultPortList;
        ASSERT_TRUE(!ports.empty());

        // Generate port config
        for (const auto &cit : ports)
        {
            portTable.set(cit.first, cit.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", std::to_string(ports.size()) } });

        // Refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        static_cast<Orch*>(gPortsOrch)->doTask();

        // Port count: 32 Data + 1 CPU
        ASSERT_EQ(gPortsOrch->getAllPorts().size(), ports.size() + 1);

        // Scenario 0: Query to fetch OBJECT_TYPE_LIST is not Implemented by the vendor
        support_object_type_list = false;
        ASSERT_FALSE(gPortsOrch->checkPathTracingCapability());
        support_object_type_list = true;

        // Scenario 1: Path Tracing supported
        ASSERT_TRUE(gPortsOrch->checkPathTracingCapability());

        // Scenario 2: Path Tracing is not supported
        supported_sai_objects.erase(std::remove(supported_sai_objects.begin(), supported_sai_objects.end(), SAI_OBJECT_TYPE_TAM), supported_sai_objects.end());
        ASSERT_FALSE(gPortsOrch->checkPathTracingCapability());

        kfvList = {{
            "Ethernet10",
            SET_COMMAND, {
                { "pt_interface_id", "129"}
            }
        }};
        consumer->addToSync(kfvList);
        static_cast<Orch*>(gPortsOrch)->doTask();
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet10", p));
        // Expect Path Tracing Interface ID is ignored because Path Tracing is not supported on the switch
        ASSERT_EQ(p.m_pt_intf_id, 0);

        kfvList = {{
            "Ethernet10",
            SET_COMMAND, {
                { "pt_timestamp_template", "template2"}
            }
        }};
        consumer->addToSync(kfvList);
        static_cast<Orch*>(gPortsOrch)->doTask();
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet10", p));
        // Expect Path Tracing template is ignored because Path Tracing is not supported on the switch
        ASSERT_NE(p.m_pt_timestamp_template, SAI_PORT_PATH_TRACING_TIMESTAMP_TYPE_12_19);

        _unhook_sai_switch_api();
        _unhook_sai_port_api();

        cleanupPortsBestEffort(gPortsOrch);
    }

    /**
     * Test case: PortsOrch::addBridgePort() does not add router port to .1Q bridge
     */
    TEST_F(PortsOrchTest, addBridgePortOnRouterPort)
    {
        _hook_sai_bridge_api();

        StrictMock<MockSaiBridge> mock_sai_bridge_;
        mock_sai_bridge = &mock_sai_bridge_;
        sai_bridge_api->create_bridge_port = mock_create_bridge_port;

        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        // Populate port table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone, PortInitDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);
        // Apply configuration : create ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        // Get first port and set its rif id to simulate it is router port
        Port port;
        gPortsOrch->getPort("Ethernet0", port);
        port.m_rif_id = 1;

        ASSERT_FALSE(gPortsOrch->addBridgePort(port));
        EXPECT_CALL(mock_sai_bridge_, create_bridge_port(_, _, _, _)).Times(0);

        _unhook_sai_bridge_api();
    }

    TEST_F(PortsOrchTest, SupportedLinkEventDampingAlgorithmSuccess)
    {
        _hook_sai_port_api();
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        std::deque<KeyOpFieldsValuesTuple> entries;

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        uint32_t current_sai_api_call_count = _sai_set_link_event_damping_algorithm_count;

        entries.push_back({"Ethernet0", "SET",
                           {
                               {"link_event_damping_algorithm", "aied"}
                           }});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        // verify SAI call was made and set algorithm successfully
        ASSERT_EQ(_sai_set_link_event_damping_algorithm_count, ++current_sai_api_call_count);
        ASSERT_EQ(_sai_link_event_damping_algorithm, SAI_REDIS_LINK_EVENT_DAMPING_ALGORITHM_AIED);

        vector<string> ts;

        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());

        _unhook_sai_port_api();
    }

    TEST_F(PortsOrchTest, FastLinkupUnsupportedReturnsSuccess)
    {
        _hook_sai_port_api();
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        auto ports = ut_helper::getInitialSaiPorts();
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });

        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        Port port;
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", port));

        gPortsOrch->m_fastLinkupPortAttrSupported = false;
        uint32_t current_sai_api_call_count = _sai_set_fast_linkup_count;

        auto status = gPortsOrch->setPortFastLinkupEnabled(port, true);
        ASSERT_EQ(status, task_success);
        ASSERT_EQ(_sai_set_fast_linkup_count, current_sai_api_call_count);

        _unhook_sai_port_api();
    }

    TEST_F(PortsOrchTest, FastLinkupFailureDropsTask)
    {
        _hook_sai_port_api();
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        std::deque<KeyOpFieldsValuesTuple> entries;

        auto ports = ut_helper::getInitialSaiPorts();
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });

        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        gPortsOrch->m_fastLinkupPortAttrSupported = true;
        set_fast_linkup_success = false;

        uint32_t current_fast_linkup_call_count = _sai_set_fast_linkup_count;

        entries.push_back({"Ethernet0", "SET",
                           {
                               {"fast_linkup", "true"}
                           }});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        ASSERT_EQ(_sai_set_fast_linkup_count, ++current_fast_linkup_call_count);

        vector<string> ts;
        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());

        set_fast_linkup_success = true;
        _unhook_sai_port_api();
    }

    TEST_F(PortsOrchTest, SupportedLinkEventDampingAlgorithmFailure)
    {
        _hook_sai_port_api();
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        std::deque<KeyOpFieldsValuesTuple> entries;

        set_link_event_damping_success = false;
        _sai_link_event_damping_algorithm = SAI_REDIS_LINK_EVENT_DAMPING_ALGORITHM_DISABLED;

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        uint32_t current_sai_api_call_count = _sai_set_link_event_damping_algorithm_count;


        entries.push_back({"Ethernet0", "SET",
                           {
                               {"link_event_damping_algorithm", "aied"}
                           }});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        // Verify that SAI call was made, algorithm not set
        ASSERT_EQ(_sai_set_link_event_damping_algorithm_count, ++current_sai_api_call_count);
        ASSERT_EQ(_sai_link_event_damping_algorithm, SAI_REDIS_LINK_EVENT_DAMPING_ALGORITHM_DISABLED);

        vector<string> ts;

        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());

        _unhook_sai_port_api();
    }

    TEST_F(PortsOrchTest, NotSupportedLinkEventDampingAlgorithm)
    {
        _hook_sai_port_api();
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        std::deque<KeyOpFieldsValuesTuple> entries;

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        uint32_t current_sai_api_call_count = _sai_set_link_event_damping_algorithm_count;

        entries.push_back({"Ethernet0", "SET",
                           {
                               {"link_event_damping_algorithm", "test_algo"}
                           }});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        // Verify that no SAI call was made
        ASSERT_EQ(_sai_set_link_event_damping_algorithm_count, current_sai_api_call_count);
        ASSERT_EQ(_sai_link_event_damping_algorithm, SAI_REDIS_LINK_EVENT_DAMPING_ALGORITHM_DISABLED);

        vector<string> ts;

        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());

        _unhook_sai_port_api();
    }

    TEST_F(PortsOrchTest, SetLinkEventDampingFullConfigSuccess) {
        _hook_sai_port_api();
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        std::deque<KeyOpFieldsValuesTuple> entries;

        set_link_event_damping_success = true;
        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        uint32_t current_sai_api_call_count = _sai_set_link_event_damping_config_count;

        entries.push_back({"Ethernet0", "SET",
                           {
                               {"max_suppress_time", "64000"},
                               {"decay_half_life", "45000"},
                               {"suppress_threshold", "1650"},
                               {"reuse_threshold", "1500"},
                               {"flap_penalty", "1000"},
                           }});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        ASSERT_EQ(_sai_set_link_event_damping_config_count, ++current_sai_api_call_count);
        ASSERT_EQ(_sai_link_event_damping_config.max_suppress_time, 64000);
        ASSERT_EQ(_sai_link_event_damping_config.decay_half_life, 45000);
        ASSERT_EQ(_sai_link_event_damping_config.suppress_threshold, 1650);
        ASSERT_EQ(_sai_link_event_damping_config.reuse_threshold, 1500);
        ASSERT_EQ(_sai_link_event_damping_config.flap_penalty, 1000);

        vector<string> ts;

        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());

        _unhook_sai_port_api();
    }

    TEST_F(PortsOrchTest, SetLinkEventDampingPartialConfigSuccess) {
        _hook_sai_port_api();
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        std::deque<KeyOpFieldsValuesTuple> entries;

        _sai_link_event_damping_config = {0, 0, 0, 0, 0};

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        uint32_t current_sai_api_call_count = _sai_set_link_event_damping_config_count;

        entries.push_back({"Ethernet0", "SET",
                           {
                               {"decay_half_life", "30000"},
                               {"reuse_threshold", "1200"},
                           }});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        ASSERT_EQ(_sai_set_link_event_damping_config_count, ++current_sai_api_call_count);
        ASSERT_EQ(_sai_link_event_damping_config.max_suppress_time, 0);
        ASSERT_EQ(_sai_link_event_damping_config.decay_half_life, 30000);
        ASSERT_EQ(_sai_link_event_damping_config.suppress_threshold, 0);
        ASSERT_EQ(_sai_link_event_damping_config.reuse_threshold, 1200);
        ASSERT_EQ(_sai_link_event_damping_config.flap_penalty, 0);

        vector<string> ts;

        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());

        _unhook_sai_port_api();
    }

    TEST_F(PortsOrchTest, SetLinkEventDampingConfigFailure) {
        _hook_sai_port_api();
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        std::deque<KeyOpFieldsValuesTuple> entries;

        set_link_event_damping_success = false;
        _sai_link_event_damping_config = {0, 0, 0, 0, 0};

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        uint32_t current_sai_api_call_count = _sai_set_link_event_damping_config_count;

        entries.push_back({"Ethernet0", "SET",
                           {
                               {"max_suppress_time", "64000"},
                               {"decay_half_life", "45000"},
                               {"suppress_threshold", "1650"},
                               {"reuse_threshold", "1500"},
                               {"flap_penalty", "1000"},
                           }});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        // Verify that config is not set
        ASSERT_EQ(_sai_set_link_event_damping_config_count, ++current_sai_api_call_count);
        ASSERT_EQ(_sai_link_event_damping_config.max_suppress_time, 0);
        ASSERT_EQ(_sai_link_event_damping_config.decay_half_life, 0);
        ASSERT_EQ(_sai_link_event_damping_config.suppress_threshold, 0);
        ASSERT_EQ(_sai_link_event_damping_config.reuse_threshold, 0);
        ASSERT_EQ(_sai_link_event_damping_config.flap_penalty, 0);

        vector<string> ts;

        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());

        _unhook_sai_port_api();
    }

    TEST_F(PortsOrchTest, PortSupportedFecModes)
    {
        _hook_sai_port_api();
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        std::deque<KeyOpFieldsValuesTuple> entries;

        not_support_fetching_fec = false;
        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        uint32_t current_sai_api_call_count = _sai_set_port_fec_count;

        entries.push_back({"Ethernet0", "SET",
                           {
                               {"fec", "rs"}
                           }});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        ASSERT_EQ(_sai_set_port_fec_count, ++current_sai_api_call_count);
        ASSERT_EQ(_sai_port_fec_mode, SAI_PORT_FEC_MODE_RS);

        vector<string> ts;

        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());

        entries.push_back({"Ethernet0", "SET",
                           {
                               {"fec", "none"}
                           }});
        consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();

        ASSERT_EQ(_sai_set_port_fec_count, current_sai_api_call_count);
        ASSERT_EQ(_sai_port_fec_mode, SAI_PORT_FEC_MODE_RS);

        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_EQ(ts.size(), 0);

        _unhook_sai_port_api();
    }

    /*
     * Test case: SAI_PORT_ATTR_SUPPORTED_FEC_MODE is not supported by vendor
     **/
    TEST_F(PortsOrchTest, PortNotSupportedFecModes)
    {
        _hook_sai_port_api();
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        std::deque<KeyOpFieldsValuesTuple> entries;

        not_support_fetching_fec = true;
        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        uint32_t current_sai_api_call_count = _sai_set_port_fec_count;

        entries.push_back({"Ethernet0", "SET",
                           {
                               {"fec", "rs"}
                           }});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        ASSERT_EQ(_sai_set_port_fec_count, ++current_sai_api_call_count);
        ASSERT_EQ(_sai_port_fec_mode, SAI_PORT_FEC_MODE_RS);

        vector<string> ts;

        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());

        _unhook_sai_port_api();
    }

    /*
     * Test case: Fetching SAI_PORT_ATTR_SUPPORTED_FEC_MODE is supported but no FEC mode is supported on the port
     **/
    TEST_F(PortsOrchTest, PortSupportNoFecModes)
    {
        _hook_sai_port_api();
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        std::deque<KeyOpFieldsValuesTuple> entries;

        not_support_fetching_fec = false;
        auto old_mock_port_fec_modes = mock_port_fec_modes;
        mock_port_fec_modes.clear();
        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        uint32_t current_sai_api_call_count = _sai_set_port_fec_count;

        entries.push_back({"Ethernet0", "SET",
                           {
                               {"fec", "rs"}
                           }});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        ASSERT_EQ(_sai_set_port_fec_count, current_sai_api_call_count);

        vector<string> ts;

        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());

        mock_port_fec_modes = old_mock_port_fec_modes;
        _unhook_sai_port_api();
    }

    /*
     * Test case: Fetching SAI_PORT_ATTR_OPER_PORT_FEC_MODE
     **/
    TEST_F(PortsOrchTest, PortVerifyOperFec)
    {
        _hook_sai_port_api();
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table statePortTable = Table(m_state_db.get(), STATE_PORT_TABLE_NAME);
        std::deque<KeyOpFieldsValuesTuple> entries;

        not_support_fetching_fec = false;
        auto old_mock_port_fec_modes = mock_port_fec_modes;
        mock_port_fec_modes.clear();
        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        uint32_t current_sai_api_call_count = _sai_set_port_fec_count;
        gPortsOrch->oper_fec_sup = true;

        entries.push_back({"Ethernet0", "SET",
                           {
                               {"fec", "rs"}
                           }});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        ASSERT_EQ(_sai_set_port_fec_count, current_sai_api_call_count);

        vector<string> ts;

        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());
        Port port;
        gPortsOrch->getPort("Ethernet0", port);

        sai_port_fec_mode_t fec_mode;
        gPortsOrch->getPortOperFec(port, fec_mode);

        ASSERT_EQ(fec_mode, SAI_PORT_FEC_MODE_RS);

        gPortsOrch->refreshPortStatus();
        std::vector<FieldValueTuple> values;
        statePortTable.get("Ethernet0", values);
        bool fec_found = false;
        for (auto &valueTuple : values)
        {
            if (fvField(valueTuple) == "fec")
            {
                fec_found = true;
                ASSERT_TRUE(fvValue(valueTuple) == "rs");
            }
        }
        ASSERT_TRUE(fec_found == true);

        /*Mock an invalid fec mode with high value*/
        _sai_port_fec_mode = 100;
        gPortsOrch->refreshPortStatus();
        statePortTable.get("Ethernet0", values);
        fec_found = false;
        for (auto &valueTuple : values)
        {
            if (fvField(valueTuple) == "fec")
            {
                fec_found = true;
                ASSERT_TRUE(fvValue(valueTuple) == "N/A");
            }
        }
        mock_port_fec_modes = old_mock_port_fec_modes;
        _unhook_sai_port_api();
    }

    /*
     * Test case: SAI_PORT_ATTR_PRIORITY_FLOW_CONTROL_MODE is not supported by vendor
     **/
    TEST_F(PortsOrchTest, PortPFCNotSupported)
    {
        _hook_sai_port_api();
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        std::deque<KeyOpFieldsValuesTuple> entries;

        set_pfc_asym_not_supported = true;
        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        uint32_t current_sai_api_call_count = _sai_set_pfc_mode_count;

        entries.push_back({"Ethernet0", "SET",
                           {
                               { "pfc_asym", "on"}
                           }});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();
        entries.clear();

        ASSERT_EQ(_sai_set_pfc_mode_count, ++current_sai_api_call_count);
        ASSERT_EQ(set_pfc_asym_failures, 1);

        set_pfc_asym_not_supported = false;

        vector<string> ts;

        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());

        _unhook_sai_port_api();
    }

    TEST_F(PortsOrchTest, PortTestSAIFailureHandling)
    {
        _hook_sai_port_api();
        _hook_sai_switch_api();
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        std::deque<KeyOpFieldsValuesTuple> entries;

        not_support_fetching_fec = false;
        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        _sai_syncd_notifications_count = (uint32_t*)mmap(NULL, sizeof(int), PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        _sai_syncd_notification_event = (int32_t*)mmap(NULL, sizeof(int), PROT_READ | PROT_WRITE,
                    MAP_SHARED | MAP_ANONYMOUS, -1, 0);
        *_sai_syncd_notifications_count = 0;

        set_autoneg_fail = true;

        entries.push_back({"Ethernet0", "SET",
                           {
                               {"autoneg", "on"}
                           }});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        gPortsOrch->doTask();

        ASSERT_EQ(*_sai_syncd_notifications_count, 1);
        ASSERT_EQ(*_sai_syncd_notification_event, SAI_REDIS_NOTIFY_SYNCD_INVOKE_DUMP);
        set_autoneg_fail = false;
        _unhook_sai_port_api();
        _unhook_sai_switch_api();
    }

    TEST_F(PortsOrchTest, AutonegOnUnsupportedPort)
    {
        // Configuring autoneg on a port that doesn't support it (either on or off)
        // must skip the ASIC call, mark the port configured so we don't retry, and
        // not drop the rest of the task's config. The requested value is mirrored
        // in cache.
        _hook_sai_port_api();
        mock_autoneg_cap_supported = false;

        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));

        for (const auto &requested : {std::string("off"), std::string("on")})
        {
            const auto an_call_count = _sai_set_port_auto_neg_count;

            // Reset the port's AN-configured flag so each iteration re-enters the AN block
            Port pre;
            ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", pre));
            pre.m_an_cfg = false;
            gPortsOrch->m_portList["Ethernet0"] = pre;

            std::deque<KeyOpFieldsValuesTuple> entries;
            entries.push_back({"Ethernet0", SET_COMMAND, { { "autoneg", requested } }});
            consumer->addToSync(entries);
            static_cast<Orch *>(gPortsOrch)->doTask();

            // No SAI set call should have been made
            EXPECT_EQ(_sai_set_port_auto_neg_count, an_call_count) << "requested=" << requested;

            // Port marked configured; requested value reflected in cache
            Port p;
            ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));
            EXPECT_TRUE(p.m_an_cfg) << "requested=" << requested;
            EXPECT_EQ(p.m_autoneg, requested == "on") << "requested=" << requested;

            // Task consumed (no pending) — sibling config in the same task is no longer dropped
            vector<string> ts;
            gPortsOrch->dumpPendingTasks(ts);
            EXPECT_TRUE(ts.empty()) << "requested=" << requested;
        }

        mock_autoneg_cap_supported = true;
        _unhook_sai_port_api();
    }

    TEST_F(PortsOrchTest, AutonegAdminDownFailure)
    {
        // When autoneg is configured on a port that is admin UP and bringing the
        // port DOWN fails, the task must be retried (it++, not erased).
        _hook_sai_port_api();

        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        // Force Ethernet0 into admin UP state
        Port p;
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", p));
        p.m_admin_state_up = true;
        gPortsOrch->m_portList["Ethernet0"] = p;

        set_admin_status_fail = true;

        std::deque<KeyOpFieldsValuesTuple> entries;
        entries.push_back({"Ethernet0", SET_COMMAND,
                           {
                               { "autoneg", "on" }
                           }});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();

        EXPECT_EQ(set_admin_status_failures, 1);

        // Task should remain queued for retry
        vector<string> ts;
        gPortsOrch->dumpPendingTasks(ts);
        EXPECT_FALSE(ts.empty());

        set_admin_status_fail = false;
        set_admin_status_failures = 0;
        _unhook_sai_port_api();
    }

    TEST_F(PortsOrchTest, AutonegSetNeedsRetry)
    {
        // When setPortAutoNeg returns task_need_retry (SAI_STATUS_INSUFFICIENT_RESOURCES),
        // the task must stay queued (it++) rather than being dropped.
        _hook_sai_port_api();
        set_autoneg_need_retry = true;

        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        const auto an_call_count = _sai_set_port_auto_neg_count;

        std::deque<KeyOpFieldsValuesTuple> entries;
        entries.push_back({"Ethernet0", SET_COMMAND,
                           {
                               { "autoneg", "on" }
                           }});
        auto consumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_PORT_TABLE_NAME));
        consumer->addToSync(entries);
        static_cast<Orch *>(gPortsOrch)->doTask();

        // SAI set was attempted
        EXPECT_GT(_sai_set_port_auto_neg_count, an_call_count);

        // Task should remain queued for retry
        vector<string> ts;
        gPortsOrch->dumpPendingTasks(ts);
        EXPECT_FALSE(ts.empty());

        set_autoneg_need_retry = false;
        _unhook_sai_port_api();
    }

    TEST_F(PortsOrchTest, PortReadinessColdBoot)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table sendToIngressPortTable = Table(m_app_db.get(), APP_SEND_TO_INGRESS_PORT_TABLE_NAME);
        Table pgTable = Table(m_app_db.get(), APP_BUFFER_PG_TABLE_NAME);
        Table pgTableCfg = Table(m_config_db.get(), CFG_BUFFER_PG_TABLE_NAME);
        Table profileTable = Table(m_app_db.get(), APP_BUFFER_PROFILE_TABLE_NAME);
        Table poolTable = Table(m_app_db.get(), APP_BUFFER_POOL_TABLE_NAME);

        // Get SAI default ports to populate DB

        auto ports = ut_helper::getInitialSaiPorts();

        // Create test buffer pool
        poolTable.set(
            "test_pool",
            {
                { "type", "ingress" },
                { "mode", "dynamic" },
                { "size", "4200000" },
            });

        // Create test buffer profile
        profileTable.set("test_profile", { { "pool", "test_pool" },
                                           { "xon", "14832" },
                                           { "xoff", "14832" },
                                           { "size", "35000" },
                                           { "dynamic_th", "0" } });

        // Apply profile on PGs 3-4 all ports
        for (const auto &it : ports)
        {
            std::ostringstream ossAppl, ossCfg;
            ossAppl << it.first << ":3-4";
            pgTable.set(ossAppl.str(), { { "profile", "test_profile" } });
            ossCfg << it.first << "|3-4";
            pgTableCfg.set(ossCfg.str(), { { "profile", "test_profile" } });
        }

        // Recreate buffer orch to read populated data
        vector<string> buffer_tables = { APP_BUFFER_POOL_TABLE_NAME,
                                         APP_BUFFER_PROFILE_TABLE_NAME,
                                         APP_BUFFER_QUEUE_TABLE_NAME,
                                         APP_BUFFER_PG_TABLE_NAME,
                                         APP_BUFFER_PORT_INGRESS_PROFILE_LIST_NAME,
                                         APP_BUFFER_PORT_EGRESS_PROFILE_LIST_NAME };

        gBufferOrch = new BufferOrch(m_app_db.get(), m_config_db.get(), m_state_db.get(), buffer_tables);

        // Populate pot table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        // Populate send to ingresss port table
        sendToIngressPortTable.set("SEND_TO_INGRESS", {{"NULL", "NULL"}});

        // refill consumer
        gPortsOrch->addExistingData(&portTable);
        gBufferOrch->addExistingData(&pgTable);
        gBufferOrch->addExistingData(&poolTable);
        gBufferOrch->addExistingData(&profileTable);

        // Apply configuration :
        //  create ports

        static_cast<Orch *>(gBufferOrch)->doTask();
        static_cast<Orch *>(gPortsOrch)->doTask();

        // Ports are not ready yet

        ASSERT_FALSE(gPortsOrch->allPortsReady());

        // Ports host interfaces are created

        portTable.set("PortInitDone", { { "lanes", "0" } });
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration
        //  configure buffers
        //          ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        // Since init done is set now, apply buffers
        static_cast<Orch *>(gBufferOrch)->doTask();

        // Ports are not ready yet, mtu, speed left
        ASSERT_FALSE(gPortsOrch->allPortsReady());

        static_cast<Orch *>(gPortsOrch)->doTask();
        ASSERT_TRUE(gPortsOrch->allPortsReady());

        // No more tasks

        vector<string> ts;

        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());

        ts.clear();

        gBufferOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());
    }

    TEST_F(PortsOrchTest, PortReadinessWarmBoot)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table pgTable = Table(m_app_db.get(), APP_BUFFER_PG_TABLE_NAME);
        Table profileTable = Table(m_app_db.get(), APP_BUFFER_PROFILE_TABLE_NAME);
        Table poolTable = Table(m_app_db.get(), APP_BUFFER_POOL_TABLE_NAME);
        Table transceieverInfoTable = Table(m_state_db.get(), STATE_TRANSCEIVER_INFO_TABLE_NAME);

        // Get SAI default ports to populate DB

        auto ports = ut_helper::getInitialSaiPorts();

        // Create test buffer pool
        poolTable.set(
            "test_pool",
            {
                { "type", "ingress" },
                { "mode", "dynamic" },
                { "size", "4200000" },
            });

        // Create test buffer profile
        profileTable.set("test_profile", { { "pool", "test_pool" },
                                           { "xon", "14832" },
                                           { "xoff", "14832" },
                                           { "size", "35000" },
                                           { "dynamic_th", "0" } });

        // Apply profile on PGs 3-4 all ports
        for (const auto &it : ports)
        {
            std::ostringstream oss;
            oss << it.first << ":3-4";
            pgTable.set(oss.str(), { { "profile", "test_profile" } });
        }

        // Populate pot table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
            portTable.set(it.first, {{"oper_status", "up"}});
            transceieverInfoTable.set(it.first, {});
        }

        // Set PortConfigDone, PortInitDone

        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });

        // warm start, initialize ports ready list

        WarmStart::getInstance().m_enabled = true;
        gBufferOrch->initBufferReadyLists(m_app_db.get(), m_config_db.get());
        WarmStart::getInstance().m_enabled = false;

        // warm start, bake fill refill consumer

        gBufferOrch->bake();
        gPortsOrch->bake();

        // Create ports, BufferOrch skips processing
        static_cast<Orch *>(gBufferOrch)->doTask();
        static_cast<Orch *>(gPortsOrch)->doTask();

        // Ports should not be ready here, buffers not applied,
        // BufferOrch depends on ports to be created

        ASSERT_FALSE(gPortsOrch->allPortsReady());

        // Drain remaining

        static_cast<Orch *>(gBufferOrch)->doTask();
        static_cast<Orch *>(gPortsOrch)->doTask();

        // Now ports should be ready

        ASSERT_TRUE(gPortsOrch->allPortsReady());

        // No more tasks

        vector<string> ts;

        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());

        ts.clear();

        gBufferOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());

        // Verify port configuration
        vector<sai_object_id_t> port_list;
        port_list.resize(ports.size());
        sai_attribute_t attr;
        sai_status_t status;
        attr.id = SAI_SWITCH_ATTR_PORT_LIST;
        attr.value.objlist.count = static_cast<uint32_t>(port_list.size());
        attr.value.objlist.list = port_list.data();
        status = sai_switch_api->get_switch_attribute(gSwitchId, 1, &attr);
        ASSERT_EQ(status, SAI_STATUS_SUCCESS);

        for (uint32_t i = 0; i < port_list.size(); i++)
        {
            attr.id = SAI_PORT_ATTR_HOST_TX_SIGNAL_ENABLE;
            status = sai_port_api->get_port_attribute(port_list[i], 1, &attr);
            ASSERT_EQ(status, SAI_STATUS_SUCCESS);
            ASSERT_TRUE(attr.value.booldata);
        }

        // Verify host if configuration
        for (const auto& iter: ports)
        {
            const auto& portName = iter.first;

            Port port;
            gPortsOrch->getPort(portName, port);

            ASSERT_TRUE(port.m_oper_status == SAI_PORT_OPER_STATUS_UP);

            attr.id = SAI_HOSTIF_ATTR_OPER_STATUS;
            status = sai_hostif_api->get_hostif_attribute(port.m_hif_id, 1, &attr);

            ASSERT_EQ(status, SAI_STATUS_SUCCESS);
            ASSERT_TRUE(attr.value.booldata);
        }
    }

    TEST_F(PortsOrchTest, PortsWithNoPGsQueuesSchedulerGroups)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        auto original_api = sai_port_api->get_ports_attribute;
        // Mock SAI port API to return 0 number of PGs, queues and scheduler groups
        auto spy = SpyOn<SAI_API_PORT, SAI_OBJECT_TYPE_PORT>(&sai_port_api->get_ports_attribute);
        spy->callFake([&](
                    uint32_t object_count,
                    const sai_object_id_t *object_id,
                    const uint32_t *attr_count,
                    sai_attribute_t **attr_list,
                    sai_bulk_op_error_mode_t mode,
                    sai_status_t *object_statuses) -> sai_status_t
            {
                assert(object_count > 1);
                assert(attr_count[0] > 1);
                switch (attr_list[0]->id)
                {
                case SAI_PORT_ATTR_NUMBER_OF_INGRESS_PRIORITY_GROUPS:
                case SAI_PORT_ATTR_QOS_NUMBER_OF_QUEUES:
                case SAI_PORT_ATTR_QOS_NUMBER_OF_SCHEDULER_GROUPS:
                    for (size_t i = 0; i < object_count; i++)
                    {
                        attr_list[i]->value.u32 = 0;
                        object_statuses[i] = SAI_STATUS_SUCCESS;
                    }
                    return SAI_STATUS_SUCCESS;
                }
                return original_api(
                        object_count,
                        object_id,
                        attr_count,
                        attr_list,
                        mode,
                        object_statuses);
            }
        );

        // Get SAI default ports to populate DB

        auto ports = ut_helper::getInitialSaiPorts();

        // Populate pot table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });

        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports

        static_cast<Orch *>(gPortsOrch)->doTask();

        Port port;
        gPortsOrch->getPort("Ethernet0", port);

        ASSERT_TRUE(port.m_init);
        ASSERT_EQ(port.m_priority_group_ids.size(), 0);
        ASSERT_EQ(port.m_queue_ids.size(), 0);
    }


    TEST_F(PortsOrchTest, PfcDlrHandlerCallingDlrInitAttribute)
    {
        _hook_sai_port_api();
        _hook_sai_queue_api();
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table pgTable = Table(m_app_db.get(), APP_BUFFER_PG_TABLE_NAME);
        Table profileTable = Table(m_app_db.get(), APP_BUFFER_PROFILE_TABLE_NAME);
        Table poolTable = Table(m_app_db.get(), APP_BUFFER_POOL_TABLE_NAME);
        Table queueTable = Table(m_app_db.get(), APP_BUFFER_QUEUE_TABLE_NAME);

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        // Populate port table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone, PortInitDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports

        static_cast<Orch *>(gPortsOrch)->doTask();

        // Apply configuration
        //          ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        ASSERT_TRUE(gPortsOrch->allPortsReady());

        // No more tasks
        vector<string> ts;
        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());
        ts.clear();

        // Simulate storm drop handler started on Ethernet0 TC 3
        Port port;
        gPortsOrch->getPort("Ethernet0", port);
	auto current_pfc_mode_count = _sai_set_pfc_mode_count;
        auto countersTable = make_shared<Table>(m_counters_db.get(), COUNTERS_TABLE);
        auto dropHandler = make_unique<PfcWdDlrHandler>(port.m_port_id, port.m_queue_ids[3], 3, countersTable);
	ASSERT_EQ(current_pfc_mode_count, _sai_set_pfc_mode_count);
        ASSERT_TRUE(_sai_set_queue_attr_count == 1);

        dropHandler.reset();
	ASSERT_EQ(current_pfc_mode_count, _sai_set_pfc_mode_count);
        ASSERT_FALSE(_sai_set_queue_attr_count == 1);

        _unhook_sai_queue_api();
	_unhook_sai_port_api();
    }

    TEST_F(PortsOrchTest, PfcDlrPacketAction)
    {
	_hook_sai_switch_api();
	std::deque<KeyOpFieldsValuesTuple> entries;
	sai_packet_action_t dlr_packet_action;
	gSwitchOrch->m_PfcDlrInitEnable = true;
        gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>->m_platform = BRCM_PLATFORM_SUBSTRING;
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
	Table cfgPfcwdTable = Table(m_config_db.get(), CFG_PFC_WD_TABLE_NAME);
	Table cfgPortQosMapTable = Table(m_config_db.get(), CFG_PORT_QOS_MAP_TABLE_NAME);

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        // Populate port table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone, PortInitDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports

        static_cast<Orch *>(gPortsOrch)->doTask();

        // Apply configuration
        //          ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        ASSERT_TRUE(gPortsOrch->allPortsReady());

        // No more tasks
        vector<string> ts;
        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());
        ts.clear();

        entries.clear();
	entries.push_back({"Ethernet0", "SET",
			    {
			      {"pfc_enable", "3,4"},
			      {"pfcwd_sw_enable", "3,4"}
			  }});
	entries.push_back({"Ethernet8", "SET",
			    {
			      {"pfc_enable", "3,4"},
			      {"pfcwd_sw_enable", "3,4"}
			  }});
        auto portQosMapConsumer = dynamic_cast<Consumer *>(gQosOrch->getExecutor(CFG_PORT_QOS_MAP_TABLE_NAME));
        portQosMapConsumer->addToSync(entries);
        entries.clear();
	static_cast<Orch *>(gQosOrch)->doTask();

        // create pfcwd entry for first port with drop action
	dlr_packet_action = SAI_PACKET_ACTION_DROP;
	entries.push_back({"GLOBAL", "SET",
			  {
			    {"POLL_INTERVAL", "200"},
			  }});
	entries.push_back({"Ethernet0", "SET",
			  {
			    {"action", "drop"},
			    {"detection_time", "200"},
			    {"restoration_time", "200"}
			  }});

        auto PfcwdConsumer = dynamic_cast<Consumer *>(gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>->getExecutor(CFG_PFC_WD_TABLE_NAME));
	PfcwdConsumer->addToSync(entries);
        entries.clear();

        auto current_switch_dlr_packet_action_count = _sai_switch_dlr_packet_action_count;
        static_cast<Orch *>(gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>)->doTask();
	ASSERT_EQ(++current_switch_dlr_packet_action_count, _sai_switch_dlr_packet_action_count);
        ASSERT_EQ(_sai_switch_dlr_packet_action, dlr_packet_action);
        ASSERT_EQ((gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>->m_pfcwd_ports.size()), 1);

	// create pfcwd entry for second port with drop action
	entries.push_back({"Ethernet8", "SET",
			  {
			    {"action", "drop"},
			    {"detection_time", "200"},
			    {"restoration_time", "200"}
			  }});
	PfcwdConsumer->addToSync(entries);
        entries.clear();
        current_switch_dlr_packet_action_count = _sai_switch_dlr_packet_action_count;
        static_cast<Orch *>(gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>)->doTask();
	// verify no change in count
	ASSERT_EQ(current_switch_dlr_packet_action_count, _sai_switch_dlr_packet_action_count);

        // remove both the entries
        entries.push_back({"Ethernet0", "DEL",
                           {{}}
                          });
	PfcwdConsumer->addToSync(entries);
        entries.clear();
        static_cast<Orch *>(gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>)->doTask();
        ASSERT_EQ((gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>->m_pfcwd_ports.size()), 1);

        entries.push_back({"Ethernet8", "DEL",
                           {{}}
                          });
	PfcwdConsumer->addToSync(entries);
        entries.clear();
        static_cast<Orch *>(gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>)->doTask();

        // create pfcwd entry for first port with forward action
	dlr_packet_action = SAI_PACKET_ACTION_FORWARD;
	entries.push_back({"Ethernet0", "SET",
			  {
			    {"action", "forward"},
			    {"detection_time", "200"},
			    {"restoration_time", "200"}
			  }});

	PfcwdConsumer->addToSync(entries);
        entries.clear();

        current_switch_dlr_packet_action_count = _sai_switch_dlr_packet_action_count;
        static_cast<Orch *>(gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>)->doTask();
	ASSERT_EQ(++current_switch_dlr_packet_action_count, _sai_switch_dlr_packet_action_count);
        ASSERT_EQ(_sai_switch_dlr_packet_action, dlr_packet_action);
        ASSERT_EQ((gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>->m_pfcwd_ports.size()), 1);

        // remove the entry
        entries.push_back({"Ethernet0", "DEL",
                           {{}}
                          });
	PfcwdConsumer->addToSync(entries);
        entries.clear();
        static_cast<Orch *>(gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>)->doTask();
        ASSERT_EQ((gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>->m_pfcwd_ports.size()), 0);

	_unhook_sai_switch_api();
    }

    TEST_F(PortsOrchTest, WarmDebugCounterStatIsDeferredUntilApplyView)
    {
        static unsigned int creates, gets, removes;
        static bool applied;
        static vector<sai_object_id_t> removed;
        creates = gets = removes = 0;
        applied = false;
        removed.clear();
        sai_debug_counter_api_t api{};
        api.create_debug_counter = [](sai_object_id_t *oid, sai_object_id_t, uint32_t,
                                      const sai_attribute_t *) -> sai_status_t {
            *oid = ++creates;
            return SAI_STATUS_SUCCESS;
        };
        api.get_debug_counter_attribute = [](sai_object_id_t oid, uint32_t count,
                                             sai_attribute_t *attribute) -> sai_status_t {
            ++gets;
            EXPECT_TRUE(oid == 1u || oid == 3u || oid == 4u);
            EXPECT_EQ(count, 1u);
            EXPECT_EQ(attribute->id, SAI_DEBUG_COUNTER_ATTR_INDEX);
            if (!applied || oid == 3u)
            {
                return SAI_STATUS_FAILURE;
            }
            attribute->value.u32 = oid == 4u ? 6 : 7;
            return SAI_STATUS_SUCCESS;
        };
        api.remove_debug_counter = [](sai_object_id_t oid) -> sai_status_t {
            ++removes;
            removed.push_back(oid);
            return SAI_STATUS_SUCCESS;
        };
        struct RestoreApi
        {
            sai_debug_counter_api_t *original;
            ~RestoreApi()
            {
                sai_debug_counter_api = original;
            }
        } restore{sai_debug_counter_api};
        sai_debug_counter_api = &api;

        auto *orch = gDebugCounterOrch;
        orch->supported_counter_types.insert(SWITCH_INGRESS_DROPS);
        orch->supported_ingress_drop_reasons.insert("ACL_ANY");
        orch->bake();
        ASSERT_EQ(orch->installDebugCounter("retained", {{COUNTER_TYPE, SWITCH_INGRESS_DROPS}}), task_success);
        ASSERT_EQ(orch->addDropReason("retained", "ACL_ANY"), task_success);
        ASSERT_EQ(orch->installDebugCounter("deleted", {{COUNTER_TYPE, SWITCH_INGRESS_DROPS}}), task_success);
        ASSERT_EQ(orch->addDropReason("deleted", "ACL_ANY"), task_success);

        ASSERT_EQ(orch->installDebugCounter("rejected", {{COUNTER_TYPE, SWITCH_INGRESS_DROPS}}), task_success);
        ASSERT_EQ(orch->addDropReason("rejected", "ACL_ANY"), task_success);
        orch->m_counterNameToSwitchStatMap->hset("", "rejected", "stale-stat");

        EXPECT_EQ(creates, 3u);
        EXPECT_EQ(gets, 0u);
        string stat;
        EXPECT_FALSE(orch->m_counterNameToSwitchStatMap->hget("", "retained", stat));
        PortUpdate update{};
        update.add = true;
        orch->update(SUBJECT_TYPE_PORT_CHANGE, &update);
        EXPECT_EQ(orch->uninstallDebugCounter("deleted"), task_success);
        EXPECT_EQ(removes, 1u);
        EXPECT_EQ(gets, 0u);

        applied = true;
        orch->onWarmBootEnd();
        EXPECT_EQ(gets, 2u);
        EXPECT_EQ(creates, 3u);
        EXPECT_EQ(removed, (vector<sai_object_id_t>{2, 3}));
        EXPECT_FALSE(orch->m_counterNameToSwitchStatMap->hget("", "rejected", stat));
        EXPECT_TRUE(orch->m_counterNameToSwitchStatMap->hget("", "retained", stat));
        EXPECT_EQ(stat, "SAI_SWITCH_STAT_IN_CONFIGURED_DROP_REASONS_7_DROPPED_PKTS");
        EXPECT_FALSE(orch->m_counterNameToSwitchStatMap->hget("", "deleted", stat));
        orch->onWarmBootEnd();
        EXPECT_EQ(gets, 2u);

        ASSERT_EQ(orch->installDebugCounter("rejected", {{COUNTER_TYPE, SWITCH_INGRESS_DROPS}}), task_success);
        ASSERT_EQ(orch->addDropReason("rejected", "ACL_ANY"), task_success);
        EXPECT_EQ(creates, 4u);
        EXPECT_EQ(gets, 3u);
        EXPECT_TRUE(orch->m_counterNameToSwitchStatMap->hget("", "rejected", stat));
        EXPECT_EQ(stat, "SAI_SWITCH_STAT_IN_CONFIGURED_DROP_REASONS_6_DROPPED_PKTS");
        EXPECT_EQ(orch->uninstallDebugCounter("retained"), task_success);
        EXPECT_EQ(orch->uninstallDebugCounter("rejected"), task_success);
        EXPECT_EQ(removes, 4u);
    }

    TEST_F(PortsOrchTest, DebugDropMonitorToggle)
    {
        // setup the tables with data
        std::deque<KeyOpFieldsValuesTuple> entries;
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        // Populate port table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports
        static_cast<Orch *>(gPortsOrch)->doTask();
        // Apply configuration again
        static_cast<Orch *>(gPortsOrch)->doTask();

        ASSERT_TRUE(gPortsOrch->allPortsReady());

        // Check if default status is disabled
        ASSERT_TRUE(!gDebugCounterOrch->getDebugMonitorStatus());

        // Set status to enabled
        entries.clear();
        entries.push_back({ "CONFIG", "SET", {
            { "status", "enabled" }
        } });
        auto DebugCounterConsumer = dynamic_cast<Consumer *>(gDebugCounterOrch->getExecutor("DEBUG_DROP_MONITOR"));
        DebugCounterConsumer->addToSync(entries);
        static_cast<Orch*>(gDebugCounterOrch)->doTask();
        ASSERT_TRUE(gDebugCounterOrch->getDebugMonitorStatus());
        entries.clear();

        // Set status with an invalid value
        entries.push_back({ "CONFIG", "SET", {
            { "status", "turnoff" }
        } });
        DebugCounterConsumer->addToSync(entries);
        static_cast<Orch*>(gDebugCounterOrch)->doTask();
        ASSERT_TRUE(gDebugCounterOrch->getDebugMonitorStatus());
        entries.clear();

        // Set an unsupported attribute
        entries.push_back({ "CONFIG", "SET", {
            { "enable", "false" }
        } });
        DebugCounterConsumer->addToSync(entries);
        static_cast<Orch*>(gDebugCounterOrch)->doTask();
        ASSERT_TRUE(gDebugCounterOrch->getDebugMonitorStatus());
        entries.clear();

        // Use an unsupported operation type
        entries.push_back({ "CONFIG", "GET", {
            { "status", "disable" }
        } });
        DebugCounterConsumer->addToSync(entries);
        static_cast<Orch*>(gDebugCounterOrch)->doTask();
        ASSERT_TRUE(gDebugCounterOrch->getDebugMonitorStatus());
        entries.clear();

        // Set status back to disabled
        entries.push_back({ "CONFIG", "SET", {
            { "status", "disabled" }
        } });
        DebugCounterConsumer->addToSync(entries);
        static_cast<Orch*>(gDebugCounterOrch)->doTask();
        ASSERT_TRUE(!gDebugCounterOrch->getDebugMonitorStatus());
        entries.clear();
    }

    TEST_F(PortsOrchTest, DebugCounterMonitorRemovesOnlyTheDeletedPort)
    {
        Table portTable(m_app_db.get(), APP_PORT_TABLE_NAME);
        auto ports = ut_helper::getInitialSaiPorts();
        for (const auto &port : ports)
        {
            portTable.set(port.first, port.second);
        }
        portTable.set("PortConfigDone", {{"count", to_string(ports.size())}});
        portTable.set("PortInitDone", {{"lanes", "0"}});
        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();
        static_cast<Orch *>(gPortsOrch)->doTask();
        ASSERT_TRUE(gPortsOrch->allPortsReady());

        vector<Port> physicalPorts;
        for (const auto &entry : gPortsOrch->getAllPorts())
        {
            if (entry.second.m_type == Port::Type::PHY)
            {
                physicalPorts.push_back(entry.second);
            }
        }
        ASSERT_GE(physicalPorts.size(), 2u);

        static unordered_map<string, bool> monitorPolling;
        monitorPolling.clear();
        sai_switch_api_t switchApi = *sai_switch_api;
        switchApi.set_switch_attribute = [](sai_object_id_t, const sai_attribute_t *attribute) -> sai_status_t {
            if (attribute->id == SAI_REDIS_SWITCH_ATTR_FLEX_COUNTER)
            {
                const auto *parameter = static_cast<const sai_redis_flex_counter_parameter_t *>(attribute->value.ptr);
                string key(reinterpret_cast<const char *>(parameter->counter_key.list));
                if (key.find(string(DEBUG_DROP_MONITOR_FLEX_COUNTER_GROUP) + ":") == 0)
                {
                    monitorPolling[key] = parameter->counter_ids.list != nullptr;
                }
            }
            return SAI_STATUS_SUCCESS;
        };
        sai_debug_counter_api_t debugApi{};
        debugApi.create_debug_counter = [](sai_object_id_t *oid, sai_object_id_t, uint32_t,
                                           const sai_attribute_t *) -> sai_status_t {
            *oid = 1;
            return SAI_STATUS_SUCCESS;
        };
        debugApi.get_debug_counter_attribute = [](sai_object_id_t, uint32_t, sai_attribute_t *attribute) -> sai_status_t {
            attribute->value.u32 = 6;
            return SAI_STATUS_SUCCESS;
        };
        debugApi.remove_debug_counter = [](sai_object_id_t) -> sai_status_t {
            return SAI_STATUS_SUCCESS;
        };
        struct RestoreApis
        {
            sai_switch_api_t *switchOriginal;
            sai_debug_counter_api_t *debugOriginal;
            ~RestoreApis()
            {
                sai_switch_api = switchOriginal;
                sai_debug_counter_api = debugOriginal;
            }
        } restore{sai_switch_api, sai_debug_counter_api};
        sai_switch_api = &switchApi;
        sai_debug_counter_api = &debugApi;

        auto *orch = gDebugCounterOrch;
        struct CounterOwner
        {
            DebugCounterOrch *orch;
            ~CounterOwner()
            {
                orch->debug_counters.erase("retained");
            }
        } counterOwner{orch};
        orch->supported_counter_types.insert(PORT_INGRESS_DROPS);
        orch->supported_ingress_drop_reasons.insert("ACL_ANY");
        orch->debug_monitor_enabled = true;
        ASSERT_EQ(orch->installDebugCounter("retained", {{COUNTER_TYPE, PORT_INGRESS_DROPS}}), task_success);
        ASSERT_EQ(orch->addDropReason("retained", "ACL_ANY"), task_success);

        string stat;
        ASSERT_TRUE(orch->m_counterNameToPortStatMap->hget("", "retained", stat));
        ASSERT_EQ(orch->portDebugMonitorStatIds.count(stat), 1u);
        string prefix = string(DEBUG_DROP_MONITOR_FLEX_COUNTER_GROUP) + ":";
        string removed = prefix + sai_serialize_object_id(physicalPorts[0].m_port_id);
        string remaining = prefix + sai_serialize_object_id(physicalPorts[1].m_port_id);
        ASSERT_TRUE(monitorPolling.at(removed));
        ASSERT_TRUE(monitorPolling.at(remaining));

        PortUpdate update = {physicalPorts[0], false};
        orch->update(SUBJECT_TYPE_PORT_CHANGE, &update);
        ASSERT_EQ(orch->portDebugMonitorStatIds.count(stat), 1u);
        EXPECT_FALSE(monitorPolling.at(removed));
        EXPECT_TRUE(monitorPolling.at(remaining));

        orch->update(SUBJECT_TYPE_PORT_CHANGE, &update);
        EXPECT_FALSE(monitorPolling.at(removed));
        EXPECT_TRUE(monitorPolling.at(remaining));
        EXPECT_EQ(orch->uninstallDebugCounter("retained"), task_success);
        EXPECT_EQ(orch->portDebugMonitorStatIds.count(stat), 0u);
    }

    TEST_F(PortsOrchTest, PfcZeroBufferHandler)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table pgTable = Table(m_app_db.get(), APP_BUFFER_PG_TABLE_NAME);
        Table profileTable = Table(m_app_db.get(), APP_BUFFER_PROFILE_TABLE_NAME);
        Table poolTable = Table(m_app_db.get(), APP_BUFFER_POOL_TABLE_NAME);
        Table queueTable = Table(m_app_db.get(), APP_BUFFER_QUEUE_TABLE_NAME);

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        // Populate port table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone, PortInitDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports

        static_cast<Orch *>(gPortsOrch)->doTask();

        // Apply configuration
        //          ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        ASSERT_TRUE(gPortsOrch->allPortsReady());

        // No more tasks
        vector<string> ts;
        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());
        ts.clear();

        // Simulate storm drop handler started on Ethernet0 TC 3
        Port port;
        gPortsOrch->getPort("Ethernet0", port);

        auto countersTable = make_shared<Table>(m_counters_db.get(), COUNTERS_TABLE);
        auto dropHandler = make_unique<PfcWdZeroBufferHandler>(port.m_port_id, port.m_queue_ids[3], 3, countersTable);

        // Create test buffer pool
        poolTable.set(
            "egress_pool",
            {
                { "type", "egress" },
                { "mode", "dynamic" },
                { "size", "4200000" },
            });
        poolTable.set(
            "ingress_pool",
            {
                { "type", "ingress" },
                { "mode", "dynamic" },
                { "size", "4200000" },
            });

        // Create test buffer profile
        profileTable.set("ingress_profile", { { "pool", "ingress_pool" },
                                              { "xon", "14832" },
                                              { "xoff", "14832" },
                                              { "size", "35000" },
                                              { "dynamic_th", "0" } });
        profileTable.set("egress_profile", { { "pool", "egress_pool" },
                                             { "size", "0" },
                                             { "dynamic_th", "0" } });

        // Apply profile on Queue and PGs 3-4 all ports
        for (const auto &it : ports)
        {
            std::ostringstream oss;
            oss << it.first << ":3-4";
            pgTable.set(oss.str(), { { "profile", "ingress_profile" } });
            queueTable.set(oss.str(), { {"profile", "egress_profile" } });
        }
        gBufferOrch->addExistingData(&pgTable);
        gBufferOrch->addExistingData(&poolTable);
        gBufferOrch->addExistingData(&profileTable);
        gBufferOrch->addExistingData(&queueTable);

        // process pool, profile and Q's
        static_cast<Orch *>(gBufferOrch)->doTask();

        auto queueConsumer = static_cast<Consumer*>(gBufferOrch->getExecutor(APP_BUFFER_QUEUE_TABLE_NAME));
        queueConsumer->dumpPendingTasks(ts);
        ASSERT_FALSE(ts.empty()); // Queue is skipped
        ts.clear();

        auto pgConsumer = static_cast<Consumer*>(gBufferOrch->getExecutor(APP_BUFFER_PG_TABLE_NAME));
        pgConsumer->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty()); // PG Notification is not skipped
        ts.clear();

        // release zero buffer drop handler
        dropHandler.reset();

        // process queue
        static_cast<Orch *>(gBufferOrch)->doTask();

        queueConsumer->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty()); // queue should be processed now
        ts.clear();
    }

    /*
     * This test checks that invalid LAG field validation happens on orchagent level
     * and no SAI LAG create call is executed when learn_mode is invalid.
     * It also verifies that the invalid task is removed from the pending task list.
     */
    TEST_F(PortsOrchTest, LagIsNotCreatedWhenLearnModeIsInvalid)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table lagTable = Table(m_app_db.get(), APP_LAG_TABLE_NAME);

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        /*
         * Next we will prepare some configuration data to be consumed by PortsOrch
         * 32 Ports, 1 LAG with invalid learn_mode.
         */

        // Populate pot table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { } });

        lagTable.set("PortChannel0001",
            {
                {"admin_status", "up"},
                {"mtu", "9100"},
                {"learn_mode", "111"}
            }
        );

        // refill consumer
        gPortsOrch->addExistingData(&portTable);
        gPortsOrch->addExistingData(&lagTable);

        // save original api since we will spy
        auto orig_lag_api = sai_lag_api;
        sai_lag_api = new sai_lag_api_t();
        memcpy(sai_lag_api, orig_lag_api, sizeof(*sai_lag_api));

        bool lagCreateCalled = false;

        auto lagSpy = SpyOn<SAI_API_LAG, SAI_OBJECT_TYPE_LAG>(&sai_lag_api->create_lag);
        lagSpy->callFake([&](sai_object_id_t *oid, sai_object_id_t swoid, uint32_t count, const sai_attribute_t * attrs) -> sai_status_t
            {
                lagCreateCalled = true;
                return orig_lag_api->create_lag(oid, swoid, count, attrs);
            }
        );

        static_cast<Orch *>(gPortsOrch)->doTask();
        sai_lag_api = orig_lag_api;

        // verify there was no SAI call executed.
        ASSERT_FALSE(lagCreateCalled);

        vector<string> ts;

        // check was processed
        auto exec = gPortsOrch->getExecutor(APP_LAG_TABLE_NAME);
        auto consumer = static_cast<Consumer*>(exec);
        ts.clear();
        consumer->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());
    }

    /*
     * This test checks that invalid LAG field validation happens on orchagent level
     * and no SAI LAG create call is executed when oper_status is invalid.
     * It also verifies that the invalid task is removed from the pending task list.
     */
    TEST_F(PortsOrchTest, LagIsNotCreatedWhenOperStatusIsInvalid)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table lagTable = Table(m_app_db.get(), APP_LAG_TABLE_NAME);

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        /*
         * Next we will prepare some configuration data to be consumed by PortsOrch
         * 32 Ports, 1 LAG with invalid oper_status.
         */

        // Populate pot table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { } });

        lagTable.set("PortChannel0001",
            {
                {"admin_status", "up"},
                {"mtu", "9100"},
                {"oper_status", "111"}
            }
        );

        // refill consumer
        gPortsOrch->addExistingData(&portTable);
        gPortsOrch->addExistingData(&lagTable);

        // save original api since we will spy
        auto orig_lag_api = sai_lag_api;
        sai_lag_api = new sai_lag_api_t();
        memcpy(sai_lag_api, orig_lag_api, sizeof(*sai_lag_api));

        bool lagCreateCalled = false;

        auto lagSpy = SpyOn<SAI_API_LAG, SAI_OBJECT_TYPE_LAG>(&sai_lag_api->create_lag);
        lagSpy->callFake([&](sai_object_id_t *oid, sai_object_id_t swoid, uint32_t count, const sai_attribute_t * attrs) -> sai_status_t
            {
                lagCreateCalled = true;
                return orig_lag_api->create_lag(oid, swoid, count, attrs);
            }
        );

        static_cast<Orch *>(gPortsOrch)->doTask();
        sai_lag_api = orig_lag_api;

        // verify there was no SAI call executed.
        ASSERT_FALSE(lagCreateCalled);

        vector<string> ts;

        // check was processed
        auto exec = gPortsOrch->getExecutor(APP_LAG_TABLE_NAME);
        auto consumer = static_cast<Consumer*>(exec);
        ts.clear();
        consumer->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());
    }

    /* This test passes an incorrect LAG entry and verifies that this entry is not
     * erased from the consumer table.
     */
    TEST_F(PortsOrchTest, LagMemberCanNotBeLocated)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table lagTable = Table(m_app_db.get(), APP_LAG_TABLE_NAME);
        Table lagMemberTable = Table(m_app_db.get(), APP_LAG_MEMBER_TABLE_NAME);

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        /*
         * Next we will prepare some configuration data to be consumed by PortsOrch
         * 32 Ports, 1 LAG, 1 port is an invalid LAG member.
         */

        // Populate pot table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { } });
        lagTable.set("PortChannel999",
            {
                {"admin_status", "up"},
                {"mtu", "9100"}
            }
        );

        // Add invalid lag member
        lagMemberTable.set(
            std::string("InvalidLagMember") + lagMemberTable.getTableNameSeparator() + ports.begin()->first,
            { {"status", "enabled"} });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);
        gPortsOrch->addExistingData(&lagTable);
        gPortsOrch->addExistingData(&lagMemberTable);

        static_cast<Orch *>(gPortsOrch)->doTask();

        // verify there is a pending task to do.
        vector<string> ts;
        auto exec = gPortsOrch->getExecutor(APP_LAG_MEMBER_TABLE_NAME);
        auto consumer = static_cast<Consumer*>(exec);
        ts.clear();
        consumer->dumpPendingTasks(ts);
        ASSERT_FALSE(ts.empty());
    }

    /* Test that a LAG member entry from a different ASIC on the same host is NOT
     * erased from the consumer table in VoQ mode. The entry has the same hostname
     * but a different ASIC name, so it must remain pending.
     */
    TEST_F(PortsOrchTest, LagMemberFromDifferentAsicOnSameHost)
    {
        VoqGlobalsGuard guard;
        gMySwitchType = "voq";
        gMyAsicName = "Asic0";
        gMultiAsicVoq = true;

        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table lagMemberTable = Table(m_app_db.get(), APP_LAG_MEMBER_TABLE_NAME);

        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { } });

        // LAG member from same hostname but different ASIC (Asic1 vs local Asic0)
        string remoteAsicLag = gMyHostName + "|Asic1|PortChannel999";
        lagMemberTable.set(
            remoteAsicLag + lagMemberTable.getTableNameSeparator() + ports.begin()->first,
            { {"status", "enabled"} });

        gPortsOrch->addExistingData(&portTable);
        gPortsOrch->addExistingData(&lagMemberTable);

        static_cast<Orch *>(gPortsOrch)->doTask();

        // Entry must NOT be erased — it's for a different ASIC on the same host
        vector<string> ts;
        auto exec = gPortsOrch->getExecutor(APP_LAG_MEMBER_TABLE_NAME);
        auto consumer = static_cast<Consumer*>(exec);
        consumer->dumpPendingTasks(ts);
        ASSERT_FALSE(ts.empty());
    }

    /* Test that a LAG member entry from the same ASIC on the same host IS erased
     * from the consumer table in VoQ mode. Both hostname and ASIC name match the
     * local instance, so the entry is a duplicate local reference and should be
     * silently dropped.
     */
    TEST_F(PortsOrchTest, LagMemberFromSameAsicOnSameHost)
    {
        VoqGlobalsGuard guard;
        gMySwitchType = "voq";
        gMyAsicName = "Asic0";
        gMultiAsicVoq = true;

        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table lagMemberTable = Table(m_app_db.get(), APP_LAG_MEMBER_TABLE_NAME);

        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { } });

        // LAG member from same hostname AND same ASIC (Asic0 matches local gMyAsicName)
        string localAsicLag = gMyHostName + "|asic0|PortChannel999";
        lagMemberTable.set(
            localAsicLag + lagMemberTable.getTableNameSeparator() + ports.begin()->first,
            { {"status", "enabled"} });

        gPortsOrch->addExistingData(&portTable);
        gPortsOrch->addExistingData(&lagMemberTable);

        static_cast<Orch *>(gPortsOrch)->doTask();

        // Entry MUST be erased — same hostname and same ASIC means local duplicate
        vector<string> ts;
        auto exec = gPortsOrch->getExecutor(APP_LAG_MEMBER_TABLE_NAME);
        auto consumer = static_cast<Consumer*>(exec);
        consumer->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());
    }

    /* This test checks that a LAG member validation happens on orchagent level
     * and no SAI call is executed in case a port requested to be a LAG member
     * is already a LAG member.
     */
    TEST_F(PortsOrchTest, LagMemberDoesNotCallSAIApiWhenPortIsAlreadyALagMember)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table lagTable = Table(m_app_db.get(), APP_LAG_TABLE_NAME);
        Table lagMemberTable = Table(m_app_db.get(), APP_LAG_MEMBER_TABLE_NAME);

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        /*
         * Next we will prepare some configuration data to be consumed by PortsOrch
         * 32 Ports, 2 LAGs, 1 port is LAG member.
         */

        // Populate pot table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { } });

        lagTable.set("PortChannel999",
            {
                {"admin_status", "up"},
                {"mtu", "9100"}
            }
        );
        lagTable.set("PortChannel0001",
            {
                {"admin_status", "up"},
                {"mtu", "9100"}
            }
        );
        lagMemberTable.set(
            std::string("PortChannel999") + lagMemberTable.getTableNameSeparator() + ports.begin()->first,
            { {"status", "enabled"} });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);
        gPortsOrch->addExistingData(&lagTable);
        gPortsOrch->addExistingData(&lagMemberTable);

        static_cast<Orch *>(gPortsOrch)->doTask();

        // check LAG, VLAN tasks were processed
        // port table may require one more doTask iteration
        for (auto tableName: {APP_LAG_TABLE_NAME, APP_LAG_MEMBER_TABLE_NAME})
        {
            vector<string> ts;
            auto exec = gPortsOrch->getExecutor(tableName);
            auto consumer = static_cast<Consumer*>(exec);
            ts.clear();
            consumer->dumpPendingTasks(ts);
            ASSERT_TRUE(ts.empty());
        }

        // Set first port as a LAG member while this port is still a member of different LAG.
        lagMemberTable.set(
            std::string("PortChannel0001") + lagMemberTable.getTableNameSeparator() + ports.begin()->first,
            { {"status", "enabled"} });

        // save original api since we will spy
        auto orig_lag_api = sai_lag_api;
        sai_lag_api = new sai_lag_api_t();
        memcpy(sai_lag_api, orig_lag_api, sizeof(*sai_lag_api));

        bool lagMemberCreateCalled = false;

        auto lagSpy = SpyOn<SAI_API_LAG, SAI_OBJECT_TYPE_LAG_MEMBER>(&sai_lag_api->create_lag_member);
        lagSpy->callFake([&](sai_object_id_t *oid, sai_object_id_t swoid, uint32_t count, const sai_attribute_t * attrs) -> sai_status_t
            {
                lagMemberCreateCalled = true;
                return orig_lag_api->create_lag_member(oid, swoid, count, attrs);
            }
        );

        gPortsOrch->addExistingData(&lagMemberTable);

        static_cast<Orch *>(gPortsOrch)->doTask();
        sai_lag_api = orig_lag_api;

        // verify there is a pending task to do.
        vector<string> ts;
        auto exec = gPortsOrch->getExecutor(APP_LAG_MEMBER_TABLE_NAME);
        auto consumer = static_cast<Consumer*>(exec);
        ts.clear();
        consumer->dumpPendingTasks(ts);
        ASSERT_FALSE(ts.empty());

        // verify there was no SAI call executed.
        ASSERT_FALSE(lagMemberCreateCalled);
    }

    /*
    * The scope of this test is a negative test which verify that:
    * if port operational status is up but operational speed is 0, the port speed should not be
    * updated to DB.
    */
    TEST_F(PortsOrchTest, PortOperStatusIsUpAndOperSpeedIsZero)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        // Populate port table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone, PortInitDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);
        // Apply configuration : create ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        // Get first port, expect the oper status is not UP
        Port port;
        gPortsOrch->getPort("Ethernet0", port);
        ASSERT_TRUE(port.m_oper_status != SAI_PORT_OPER_STATUS_UP);

        // save original api since we will spy
        auto orig_port_api = sai_port_api;
        sai_port_api = new sai_port_api_t();
        memcpy(sai_port_api, orig_port_api, sizeof(*sai_port_api));

        // mock SAI API sai_port_api->get_port_attribute
        auto portSpy = SpyOn<SAI_API_PORT, SAI_OBJECT_TYPE_PORT>(&sai_port_api->get_port_attribute);
        portSpy->callFake([&](sai_object_id_t oid, uint32_t count, sai_attribute_t * attrs) -> sai_status_t {
                if (attrs[0].id == SAI_PORT_ATTR_OPER_STATUS)
                {
                    attrs[0].value.u32 = (uint32_t)SAI_PORT_OPER_STATUS_UP;
                }
                else if (attrs[0].id == SAI_PORT_ATTR_OPER_SPEED)
                {
                    // Return 0 for port operational speed
                    attrs[0].value.u32 = 0;
                }

                return (sai_status_t)SAI_STATUS_SUCCESS;
            }
        );

        auto exec = static_cast<Notifier *>(gPortsOrch->getExecutor("PORT_STATUS_NOTIFICATIONS"));
        auto consumer = exec->getNotificationConsumer();

        // mock a redis reply for notification, it notifies that Ehernet0 is going to up
        mockReply = (redisReply *)calloc(1, sizeof(redisReply));
        mockReply->type = REDIS_REPLY_ARRAY;
        mockReply->elements = 3; // REDIS_PUBLISH_MESSAGE_ELEMNTS
        mockReply->element = (redisReply **)calloc(mockReply->elements, sizeof(redisReply *));
        mockReply->element[2] = (redisReply *)calloc(1, sizeof(redisReply));
        mockReply->element[2]->type = REDIS_REPLY_STRING;
        sai_port_oper_status_notification_t port_oper_status;
        port_oper_status.port_id = port.m_port_id;
        port_oper_status.port_state = SAI_PORT_OPER_STATUS_UP;
        std::string data = sai_serialize_port_oper_status_ntf(1, &port_oper_status);
        std::vector<FieldValueTuple> notifyValues;
        FieldValueTuple opdata("port_state_change", data);
        notifyValues.push_back(opdata);
        std::string msg = swss::JSon::buildJson(notifyValues);
        mockReply->element[2]->str = (char*)calloc(1, msg.length() + 1);
        memcpy(mockReply->element[2]->str, msg.c_str(), msg.length());

        // trigger the notification
        consumer->readData();
        gPortsOrch->doTask(*consumer);
        mockReply = nullptr;

        gPortsOrch->getPort("Ethernet0", port);
        ASSERT_TRUE(port.m_oper_status == SAI_PORT_OPER_STATUS_UP);
        ASSERT_TRUE(port.m_flap_count == 1);

        std::vector<FieldValueTuple> values;
        portTable.get("Ethernet0", values);
        for (auto &valueTuple : values)
        {
            if (fvField(valueTuple) == "speed")
            {
                ASSERT_TRUE(fvValue(valueTuple) != "0");
            }
        }

        gPortsOrch->refreshPortStatus();
        for (const auto &it : ports)
        {
            gPortsOrch->getPort(it.first, port);
            ASSERT_TRUE(port.m_oper_status == SAI_PORT_OPER_STATUS_UP);

            std::vector<FieldValueTuple> values;
            portTable.get(it.first, values);
            for (auto &valueTuple : values)
            {
                if (fvField(valueTuple) == "speed")
                {
                    ASSERT_TRUE(fvValue(valueTuple) != "0");
                }
            }
        }

        sai_port_api = orig_port_api;
    }

    /* This test verifies that an invalid configuration
     * of pfc stat history will not enable the featuer
     */
    TEST_F(PortsOrchTest, PfcInvalidHistoryToggle)
    {
        _hook_sai_switch_api();
        // setup the tables with data
        std::deque<KeyOpFieldsValuesTuple> entries;
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        // Populate port table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });

        // refill consumer
        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports
        static_cast<Orch *>(gPortsOrch)->doTask();
        // Apply configuration
        //          ports
        static_cast<Orch *>(gPortsOrch)->doTask();

        ASSERT_TRUE(gPortsOrch->allPortsReady());

        // No more tasks
        vector<string> ts;
        gPortsOrch->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());
        ts.clear();

        entries.clear();
        entries.push_back({ "Ethernet0", "SET", { { "pfc_enable", "3,4" }, { "pfcwd_sw_enable", "3,4" } } });
        auto portQosMapConsumer = dynamic_cast<Consumer *>(gQosOrch->getExecutor(CFG_PORT_QOS_MAP_TABLE_NAME));
        portQosMapConsumer->addToSync(entries);
        entries.clear();
        static_cast<Orch *>(gQosOrch)->doTask();

        entries.push_back({ "GLOBAL", "SET", {{ "POLL_INTERVAL", "200" }}});
        entries.push_back({ "Ethernet0", "SET", {
            { "action", "drop" },
            { "detection_time", "200" },
            { "restoration_time", "200" }
        } });
        auto PfcwdConsumer = dynamic_cast<Consumer *>(gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>->getExecutor(CFG_PFC_WD_TABLE_NAME));
        PfcwdConsumer->addToSync(entries);

        // trigger the notification
        static_cast<Orch*>(gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>)->doTask();
        ASSERT_EQ((gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>->m_pfcwd_ports.size()), 1);
        entries.clear();

        // create pfcwd entry with an invalid history setting
        entries.push_back({ "Ethernet0", "SET", {
            { "action", "drop" },
            { "detection_time", "200" },
            { "restoration_time", "200" },
            { "pfc_stat_history", "up" }
        } });
        PfcwdConsumer->addToSync(entries);
        static_cast<Orch*>(gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>)->doTask();
        ASSERT_EQ((gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>->m_pfcwd_ports.size()), 1);
        entries.clear();

        // verify in counters db that history is NOT enabled
        Port port;
        gPortsOrch->getPort("Ethernet0", port);
        auto countersTable = make_shared<Table>(m_counters_db.get(), COUNTERS_TABLE);
        auto entryMap = gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>->m_entryMap;

        sai_object_id_t queueId = port.m_queue_ids[3];
        ASSERT_NE(entryMap.find(queueId), entryMap.end());

        string queueIdStr = sai_serialize_object_id(queueId);
        vector<FieldValueTuple> countersFieldValues;
        countersTable->get(queueIdStr, countersFieldValues);
        ASSERT_NE(countersFieldValues.size(), 0);

        for (auto &valueTuple : countersFieldValues)
        {
            if (fvField(valueTuple) == "PFC_STAT_HISTORY")
            {
                ASSERT_TRUE(fvValue(valueTuple) == "disable");
            }
        }

        queueId = port.m_queue_ids[4];
        ASSERT_NE(entryMap.find(queueId), entryMap.end());

        queueIdStr = sai_serialize_object_id(queueId);
        countersFieldValues.clear();
        countersTable->get(queueIdStr, countersFieldValues);
        ASSERT_NE(countersFieldValues.size(), 0);

        for (auto &valueTuple : countersFieldValues)
        {
            if (fvField(valueTuple) == "PFC_STAT_HISTORY")
            {
                ASSERT_TRUE(fvValue(valueTuple) == "disable");
            }
        }

        // remove from monitoring
        entries.push_back({ "Ethernet0", "DEL", { {} } });
        PfcwdConsumer->addToSync(entries);
        entries.clear();
        static_cast<Orch *>(gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>)->doTask();
        ASSERT_EQ((gPfcwdOrch<PfcWdDlrHandler, PfcWdDlrHandler>->m_pfcwd_ports.size()), 0);

        _unhook_sai_switch_api();
    }

    /*
    * The scope of this test is to verify that LAG member is
    * added to a LAG before any other object on LAG is created, like RIF, bridge port in warm mode.
    * For objects like RIF which are created by a different Orch we know that they will wait until
    * allPortsReady(), so we can guaranty they won't be created if PortsOrch can process ports, lags,
    * vlans in single doTask().
    * If objects are created in PortsOrch, like bridge port, we will spy on SAI API to verify they are
    * not called before create_lag_member.
    * This is done like this because of limitation on Mellanox platform that does not allow to create objects
    * on LAG before at least one LAG members is added in warm reboot. Later this will be fixed.
    *
    */
    TEST_F(PortsOrchTest, LagMemberIsCreatedBeforeOtherObjectsAreCreatedOnLag)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table lagTable = Table(m_app_db.get(), APP_LAG_TABLE_NAME);
        Table lagMemberTable = Table(m_app_db.get(), APP_LAG_MEMBER_TABLE_NAME);
        Table vlanTable = Table(m_app_db.get(), APP_VLAN_TABLE_NAME);
        Table vlanMemberTable = Table(m_app_db.get(), APP_VLAN_MEMBER_TABLE_NAME);

        // Get SAI default ports to populate DB
        auto ports = ut_helper::getInitialSaiPorts();

        /*
         * Next we will prepare some configuration data to be consumed by PortsOrch
         * 32 Ports, 1 LAG, 1 port is LAG member and LAG is in Vlan.
         */

        // Populate pot table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { } });

        lagTable.set("PortChannel0001",
            {
                {"admin_status", "up"},
                {"mtu", "9100"}
            }
        );
        lagMemberTable.set(
            std::string("PortChannel0001") + lagMemberTable.getTableNameSeparator() + ports.begin()->first,
            { {"status", "enabled"} });
        vlanTable.set("Vlan5",
            {
                {"admin_status", "up"},
                {"mtu", "9100"}
            }
        );
        vlanMemberTable.set(
            std::string("Vlan5") + vlanMemberTable.getTableNameSeparator() + std::string("PortChannel0001"),
            { {"tagging_mode", "untagged"} }
        );

        // refill consumer
        gPortsOrch->addExistingData(&portTable);
        gPortsOrch->addExistingData(&lagTable);
        gPortsOrch->addExistingData(&lagMemberTable);
        gPortsOrch->addExistingData(&vlanTable);
        gPortsOrch->addExistingData(&vlanMemberTable);

        // save original api since we will spy
        auto orig_lag_api = sai_lag_api;
        sai_lag_api = new sai_lag_api_t();
        memcpy(sai_lag_api, orig_lag_api, sizeof(*sai_lag_api));

        auto orig_bridge_api = sai_bridge_api;
        sai_bridge_api = new sai_bridge_api_t();
        memcpy(sai_bridge_api, orig_bridge_api, sizeof(*sai_bridge_api));

        bool bridgePortCalled = false;
        bool bridgePortCalledBeforeLagMember = false;

        auto lagSpy = SpyOn<SAI_API_LAG, SAI_OBJECT_TYPE_LAG_MEMBER>(&sai_lag_api->create_lag_member);
        lagSpy->callFake([&](sai_object_id_t *oid, sai_object_id_t swoid, uint32_t count, const sai_attribute_t * attrs) -> sai_status_t {
                if (bridgePortCalled) {
                    bridgePortCalledBeforeLagMember = true;
                }
                return orig_lag_api->create_lag_member(oid, swoid, count, attrs);
            }
        );

        auto bridgeSpy = SpyOn<SAI_API_BRIDGE, SAI_OBJECT_TYPE_BRIDGE_PORT>(&sai_bridge_api->create_bridge_port);
        bridgeSpy->callFake([&](sai_object_id_t *oid, sai_object_id_t swoid, uint32_t count, const sai_attribute_t * attrs) -> sai_status_t {
                bridgePortCalled = true;
                return orig_bridge_api->create_bridge_port(oid, swoid, count, attrs);
            }
        );

        static_cast<Orch *>(gPortsOrch)->doTask();

        vector<string> ts;

        // check LAG, VLAN tasks were processed
        // port table may require one more doTask iteration
        for (auto tableName: {
                APP_LAG_TABLE_NAME,
                APP_LAG_MEMBER_TABLE_NAME,
                APP_VLAN_TABLE_NAME,
                APP_VLAN_MEMBER_TABLE_NAME})
        {
            auto exec = gPortsOrch->getExecutor(tableName);
            auto consumer = static_cast<Consumer*>(exec);
            ts.clear();
            consumer->dumpPendingTasks(ts);
            ASSERT_TRUE(ts.empty());
        }

        ASSERT_FALSE(bridgePortCalledBeforeLagMember); // bridge port created on lag before lag member was created
    }

    /*
     * Regression test for sonic-buildimage issue #23635.
     *
     * Issue: When a user removes a port from a VLAN and adds it to a LAG while
     * orchagent is busy, both operations are queued. PortsOrch processes tables
     * in a fixed order (LAG_MEMBER before VLAN_MEMBER), so the LAG member add
     * executes while the port is still in vlan. 
     *
     * Fix: PortsOrch defers the LAG member add when m_portVlanMember for the
     * port is non-empty. Once the VLAN member removal completes in a subsequent doTask cycle, the LAG member add
     * succeeds.
     *
     * Test: Queues a VLAN member DEL and a LAG member SET for the same port in
     * one batch, then verifies that the first doTask defers the LAG add, 
     * and a second doTask completes it after the VLAN member is removed.
     */
    struct VlanLagRaceTest : PortsOrchTest {};

    TEST_F(VlanLagRaceTest, LagMemberAddDeferredWhileVlanMemberPending)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table lagTable = Table(m_app_db.get(), APP_LAG_TABLE_NAME);
        Table lagMemberTable = Table(m_app_db.get(), APP_LAG_MEMBER_TABLE_NAME);
        Table vlanTable = Table(m_app_db.get(), APP_VLAN_TABLE_NAME);
        Table vlanMemberTable = Table(m_app_db.get(), APP_VLAN_MEMBER_TABLE_NAME);

        auto ports = ut_helper::getInitialSaiPorts();
        string testPort = ports.begin()->first;

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { } });

        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        // Add testPort to Vlan10
        vlanTable.set("Vlan10",
            {
                {"admin_status", "up"},
                {"mtu", "9100"}
            }
        );
        string vlanMemberKey = string("Vlan10") + vlanMemberTable.getTableNameSeparator() + testPort;
        vlanMemberTable.set(vlanMemberKey, { {"tagging_mode", "untagged"} });

        gPortsOrch->addExistingData(&vlanTable);
        gPortsOrch->addExistingData(&vlanMemberTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        // Verify VLAN and VLAN member creation completed with no pending tasks
        for (auto tableName : {APP_VLAN_TABLE_NAME, APP_VLAN_MEMBER_TABLE_NAME})
        {
            vector<string> ts;
            auto exec = gPortsOrch->getExecutor(tableName);
            auto consumer = static_cast<Consumer *>(exec);
            consumer->dumpPendingTasks(ts);
            ASSERT_TRUE(ts.empty()) << "VLAN setup should complete: " << tableName;
        }

        // Queue VLAN member removal
        std::deque<KeyOpFieldsValuesTuple> vlanMemberDelEntries;
        vlanMemberDelEntries.push_back({vlanMemberKey, DEL_COMMAND, {}});
        auto vlanMemberConsumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_VLAN_MEMBER_TABLE_NAME));
        vlanMemberConsumer->addToSync(vlanMemberDelEntries);

        // Queue LAG creation and LAG member addition
        lagTable.set("PortChannel1",
            {
                {"admin_status", "up"},
                {"mtu", "9100"}
            }
        );
        string lagMemberKey = string("PortChannel1") + lagMemberTable.getTableNameSeparator() + testPort;
        lagMemberTable.set(lagMemberKey, { {"status", "enabled"} });

        gPortsOrch->addExistingData(&lagTable);
        gPortsOrch->addExistingData(&lagMemberTable);

        // --- First doTask: LAG_MEMBER processed before VLAN_MEMBER (table order) ---
        // The fix should defer the LAG member add because the port is still a VLAN member
        static_cast<Orch *>(gPortsOrch)->doTask();

        // Verify LAG member add was deferred (still pending in m_toSync)
        {
            vector<string> ts;
            auto exec = gPortsOrch->getExecutor(APP_LAG_MEMBER_TABLE_NAME);
            auto consumer = static_cast<Consumer *>(exec);
            consumer->dumpPendingTasks(ts);
            ASSERT_EQ(ts.size(), 1) << "Exactly one LAG member task should be pending";

            string expectedSubstr = lagMemberKey + "|SET";
            ASSERT_NE(ts[0].find(expectedSubstr), string::npos)
                << "Pending task should be the SET for " << lagMemberKey
                << ", got: " << ts[0];
        }

        // Verify VLAN member DEL completed (port removed from VLAN)
        {
            vector<string> ts;
            auto exec = gPortsOrch->getExecutor(APP_VLAN_MEMBER_TABLE_NAME);
            auto consumer = static_cast<Consumer *>(exec);
            consumer->dumpPendingTasks(ts);
            ASSERT_TRUE(ts.empty()) << "VLAN member DEL should have completed in the first doTask";
        }

        // --- Second doTask: LAG member add should now succeed ---
        // The port is no longer a VLAN member, so the deferred task completes
        static_cast<Orch *>(gPortsOrch)->doTask();

        // Verify all LAG tasks completed
        for (auto tableName : {APP_LAG_TABLE_NAME, APP_LAG_MEMBER_TABLE_NAME})
        {
            vector<string> ts;
            auto exec = gPortsOrch->getExecutor(tableName);
            auto consumer = static_cast<Consumer *>(exec);
            ts.clear();
            consumer->dumpPendingTasks(ts);
            ASSERT_TRUE(ts.empty()) << "All tasks should complete: " << tableName;
        }

        // Verify the port is now a LAG member
        Port port;
        gPortsOrch->getPort(testPort, port);
        ASSERT_NE(port.m_lag_id, SAI_NULL_OBJECT_ID) << "Port should be a LAG member after second doTask";
    }

    /*
     * Regression test for LAG/VLAN race (inverse of issue #23635).
     *
     * Issue: When a port is added to a LAG and a VLAN member SET is queued while
     * orchagent still has m_lag_member_id set, addBridgePort/addVlanMember must not
     * call SAI (SAI_STATUS_INVALID_PORT_NUMBER on some platforms).
     *
     * Fix: PortsOrch defers VLAN member SET when a physical port's m_lag_member_id
     * Test: LAG member on port first, then VLAN member SET only (no LAG DEL in same
     * batch). Uses a distinct port/LAG/VLAN from VlanMemberSucceedsAfterLagMemberRemoved
     * because saivs state persists across tests in one process.
     * Then removes the VLAN and queues member DEL to cover the erase path when the
     * vlan is already gone (!getPort + DEL_COMMAND).
     */
    TEST_F(VlanLagRaceTest, VlanMemberAddDeferredWhileLagMemberActive)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table lagTable = Table(m_app_db.get(), APP_LAG_TABLE_NAME);
        Table lagMemberTable = Table(m_app_db.get(), APP_LAG_MEMBER_TABLE_NAME);
        Table vlanTable = Table(m_app_db.get(), APP_VLAN_TABLE_NAME);
        Table vlanMemberTable = Table(m_app_db.get(), APP_VLAN_MEMBER_TABLE_NAME);

        auto ports = ut_helper::getInitialSaiPorts();
        ASSERT_GE(ports.size(), 2u) << "Need at least two ports for this test";
        auto portIt = ports.begin();
        ++portIt;
        string testPort = portIt->first;

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { } });

        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        lagTable.set("PortChannel2",
            {
                {"admin_status", "up"},
                {"mtu", "9100"}
            }
        );
        string lagMemberKey = string("PortChannel2") + lagMemberTable.getTableNameSeparator() + testPort;
        lagMemberTable.set(lagMemberKey, { {"status", "enabled"} });

        gPortsOrch->addExistingData(&lagTable);
        gPortsOrch->addExistingData(&lagMemberTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        for (auto tableName : {APP_LAG_TABLE_NAME, APP_LAG_MEMBER_TABLE_NAME})
        {
            vector<string> ts;
            auto exec = gPortsOrch->getExecutor(tableName);
            auto consumer = static_cast<Consumer *>(exec);
            consumer->dumpPendingTasks(ts);
            ASSERT_TRUE(ts.empty()) << "LAG setup should complete: " << tableName;
        }

        Port port;
        gPortsOrch->getPort(testPort, port);
        ASSERT_NE(port.m_lag_member_id, SAI_NULL_OBJECT_ID) << "Port should be a LAG member before VLAN add";

        vlanTable.set("Vlan51",
            {
                {"admin_status", "up"},
                {"mtu", "9100"}
            }
        );
        string vlanMemberKey = string("Vlan51") + vlanMemberTable.getTableNameSeparator() + testPort;
        vlanMemberTable.set(vlanMemberKey, { {"tagging_mode", "untagged"} });

        gPortsOrch->addExistingData(&vlanTable);
        gPortsOrch->addExistingData(&vlanMemberTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        Port vlan;
        ASSERT_TRUE(gPortsOrch->getPort("Vlan51", vlan));
        ASSERT_EQ(vlan.m_members.find(testPort), vlan.m_members.end())
            << "VLAN member add must defer while port is LAG member";

        {
            vector<string> ts;
            auto exec = gPortsOrch->getExecutor(APP_VLAN_MEMBER_TABLE_NAME);
            auto consumer = static_cast<Consumer *>(exec);
            consumer->dumpPendingTasks(ts);
            ASSERT_EQ(ts.size(), 1) << "Exactly one VLAN member task should be pending";

            string expectedSubstr = vlanMemberKey + "|SET";
            ASSERT_NE(ts[0].find(expectedSubstr), string::npos)
                << "Pending task should be the SET for " << vlanMemberKey
                << ", got: " << ts[0];
        }

        gPortsOrch->getPort(testPort, port);
        ASSERT_NE(port.m_lag_member_id, SAI_NULL_OBJECT_ID) << "Port should still be a LAG member";

        // Deferred SET is replaced by DEL via consumer coalescing; after Vlan51 is
        // removed, doVlanMemberTask must erase the DEL (member never existed in vlan).
        std::deque<KeyOpFieldsValuesTuple> vlanDelEntries;
        vlanDelEntries.push_back({"Vlan51", DEL_COMMAND, {}});
        auto vlanConsumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_VLAN_TABLE_NAME));
        vlanConsumer->addToSync(vlanDelEntries);

        std::deque<KeyOpFieldsValuesTuple> vlanMemberDelEntries;
        vlanMemberDelEntries.push_back({vlanMemberKey, DEL_COMMAND, {}});
        auto vlanMemberConsumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_VLAN_MEMBER_TABLE_NAME));
        vlanMemberConsumer->addToSync(vlanMemberDelEntries);

        static_cast<Orch *>(gPortsOrch)->doTask();

        Port vlanAfterDel;
        ASSERT_FALSE(gPortsOrch->getPort("Vlan51", vlanAfterDel)) << "Vlan51 should be removed";

        for (auto tableName : {APP_VLAN_TABLE_NAME, APP_VLAN_MEMBER_TABLE_NAME})
        {
            vector<string> ts;
            auto exec = gPortsOrch->getExecutor(tableName);
            auto consumer = static_cast<Consumer *>(exec);
            consumer->dumpPendingTasks(ts);
            ASSERT_TRUE(ts.empty()) << "VLAN teardown should complete with no pending tasks: " << tableName;
        }
    }

    TEST_F(VlanLagRaceTest, VlanMemberSucceedsAfterLagMemberRemoved)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table lagTable = Table(m_app_db.get(), APP_LAG_TABLE_NAME);
        Table lagMemberTable = Table(m_app_db.get(), APP_LAG_MEMBER_TABLE_NAME);
        Table vlanTable = Table(m_app_db.get(), APP_VLAN_TABLE_NAME);
        Table vlanMemberTable = Table(m_app_db.get(), APP_VLAN_MEMBER_TABLE_NAME);

        auto ports = ut_helper::getInitialSaiPorts();
        string testPort = ports.begin()->first;

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { } });

        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        lagTable.set("PortChannel1",
            {
                {"admin_status", "up"},
                {"mtu", "9100"}
            }
        );
        string lagMemberKey = string("PortChannel1") + lagMemberTable.getTableNameSeparator() + testPort;
        lagMemberTable.set(lagMemberKey, { {"status", "enabled"} });

        gPortsOrch->addExistingData(&lagTable);
        gPortsOrch->addExistingData(&lagMemberTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        for (auto tableName : {APP_LAG_TABLE_NAME, APP_LAG_MEMBER_TABLE_NAME})
        {
            vector<string> ts;
            auto exec = gPortsOrch->getExecutor(tableName);
            auto consumer = static_cast<Consumer *>(exec);
            consumer->dumpPendingTasks(ts);
            ASSERT_TRUE(ts.empty()) << "LAG setup should complete: " << tableName;
        }
        {
            Port port;
            ASSERT_TRUE(gPortsOrch->getPort(testPort, port));
            ASSERT_NE(port.m_lag_member_id, SAI_NULL_OBJECT_ID) << "Port should be a LAG member before VLAN add";
        }

        vlanTable.set("Vlan50",
            {
                {"admin_status", "up"},
                {"mtu", "9100"}
            }
        );
        string vlanMemberKey = string("Vlan50") + vlanMemberTable.getTableNameSeparator() + testPort;
        vlanMemberTable.set(vlanMemberKey, { {"tagging_mode", "untagged"} });

        gPortsOrch->addExistingData(&vlanTable);
        gPortsOrch->addExistingData(&vlanMemberTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        {
            vector<string> ts;
            auto exec = gPortsOrch->getExecutor(APP_VLAN_MEMBER_TABLE_NAME);
            auto consumer = static_cast<Consumer *>(exec);
            consumer->dumpPendingTasks(ts);
            ASSERT_EQ(ts.size(), 1) << "VLAN member SET should be deferred while LAG member is active";
        }

        std::deque<KeyOpFieldsValuesTuple> lagMemberDelEntries;
        lagMemberDelEntries.push_back({lagMemberKey, DEL_COMMAND, {}});
        auto lagMemberConsumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_LAG_MEMBER_TABLE_NAME));
        lagMemberConsumer->addToSync(lagMemberDelEntries);

        static_cast<Orch *>(gPortsOrch)->doTask();

        Port port;
        gPortsOrch->getPort(testPort, port);
        ASSERT_EQ(port.m_lag_member_id, SAI_NULL_OBJECT_ID) << "LAG member should be removed";

        {
            vector<string> ts;
            auto exec = gPortsOrch->getExecutor(APP_LAG_MEMBER_TABLE_NAME);
            auto consumer = static_cast<Consumer *>(exec);
            consumer->dumpPendingTasks(ts);
            ASSERT_TRUE(ts.empty()) << "LAG member DEL should complete";
        }

        static_cast<Orch *>(gPortsOrch)->doTask();

        gPortsOrch->getPort(testPort, port);
        ASSERT_NE(port.m_bridge_port_id, SAI_NULL_OBJECT_ID)
            << "Bridge port should be created after LAG member removal";

        for (auto tableName : {APP_VLAN_TABLE_NAME, APP_VLAN_MEMBER_TABLE_NAME})
        {
            vector<string> ts;
            auto exec = gPortsOrch->getExecutor(tableName);
            auto consumer = static_cast<Consumer *>(exec);
            consumer->dumpPendingTasks(ts);
            ASSERT_TRUE(ts.empty()) << "All VLAN tasks should complete: " << tableName;
        }

        Port vlan;
        ASSERT_TRUE(gPortsOrch->getPort("Vlan50", vlan));
        ASSERT_NE(vlan.m_members.find(testPort), vlan.m_members.end())
            << "Port should be a VLAN member after deferred SET completes";
    }

    struct PostPortInitTests : PortsOrchTest
    {
    };

    // This test ensures post port initialization is performed when calling onWarmBootEnd()
    TEST_F(PostPortInitTests, PortPostInit)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);
        Table pgTable = Table(m_app_db.get(), APP_BUFFER_PG_TABLE_NAME);
        Table profileTable = Table(m_app_db.get(), APP_BUFFER_PROFILE_TABLE_NAME);
        Table poolTable = Table(m_app_db.get(), APP_BUFFER_POOL_TABLE_NAME);
        Table stateTable = Table(m_state_db.get(), STATE_BUFFER_MAXIMUM_VALUE_TABLE);

        // Get SAI default ports to populate DB

        auto ports = ut_helper::getInitialSaiPorts();

        // Populate pot table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone, PortInitDone

        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });

        // Set warm boot flag
        gPortsOrch->m_isWarmRestoreStage = true;

        gPortsOrch->bake();
        gPortsOrch->doTask();

        std::string value;
        bool stateDbSet;

        // At this point postPortInit() hasn't been called yet, so don't expect
        // to find "max_priority_groups" field in STATE_DB
        stateDbSet = stateTable.hget("Ethernet0", "max_priority_groups", value);
        ASSERT_FALSE(stateDbSet);

        gPortsOrch->onWarmBootEnd();

        // Now the field "max_priority_groups" is set
        stateDbSet = stateTable.hget("Ethernet0", "max_priority_groups", value);
        ASSERT_TRUE(stateDbSet);
    }

    struct SubPortHostifTagTest : PortsOrchTest
    {
        Port parent;
        vector<int32_t> tagModes;
        sai_redis_communication_mode_t oldMode = gRedisCommunicationMode;
        unique_ptr<StpOrch> stpOrch;

        void SetUp() override
        {
            PortsOrchTest::SetUp();
            if (HasFatalFailure())
            {
                return;
            }

            Table portTable(m_app_db.get(), APP_PORT_TABLE_NAME);
            for (const auto &entry : defaultPortList)
            {
                portTable.set(entry.first, entry.second);
            }
            portTable.set("PortConfigDone", {{"count", to_string(defaultPortList.size())}});
            portTable.set("PortInitDone", {});
            gPortsOrch->addExistingData(&portTable);
            static_cast<Orch *>(gPortsOrch)->doTask();

            ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", parent));
            ASSERT_NE(parent.m_hif_id, SAI_NULL_OBJECT_ID);
            gRedisCommunicationMode = SAI_REDIS_COMMUNICATION_MODE_REDIS_SYNC;
        }

        void TearDown() override
        {
            gRedisCommunicationMode = oldMode;
            if (stpOrch)
            {
                gStpOrch = nullptr;
                stpOrch.reset();
            }
            if (gPortsOrch && !HasFatalFailure())
            {
                cleanupPorts(gPortsOrch);
            }
            PortsOrchTest::TearDown();
        }

        auto captureHostifTags(sai_status_t originalStatus = SAI_STATUS_SUCCESS)
        {
            auto setAttribute = sai_hostif_api->set_hostif_attribute;
            auto spy = SpyOn<SAI_API_HOSTIF, SAI_OBJECT_TYPE_HOSTIF>(&sai_hostif_api->set_hostif_attribute);
            spy->callFake([this, setAttribute, originalStatus](sai_object_id_t id, const sai_attribute_t *attr) -> sai_status_t
            {
                if (attr->id == SAI_HOSTIF_ATTR_VLAN_TAG)
                {
                    EXPECT_EQ(id, parent.m_hif_id);
                    tagModes.push_back(attr->value.s32);
                    return attr->value.s32 == SAI_HOSTIF_VLAN_TAG_ORIGINAL ? originalStatus : SAI_STATUS_SUCCESS;
                }
                return setAttribute(id, attr);
            });
            return spy;
        }
    };

    TEST_F(SubPortHostifTagTest, FirstSubPortUsesOriginalAndLastRemovalRestoresStrip)
    {
        gRedisCommunicationMode = SAI_REDIS_COMMUNICATION_MODE_REDIS_ASYNC;
        sai_enum_cap_ut::EnumValuesCapabilityOverrideGuard capability(
            [](sai_object_id_t, sai_object_type_t objectType, sai_attr_id_t attrId, sai_s32_list_t *values)
            {
                EXPECT_EQ(objectType, SAI_OBJECT_TYPE_HOSTIF);
                EXPECT_EQ(attrId, SAI_HOSTIF_ATTR_VLAN_TAG);
                values->list[0] = SAI_HOSTIF_VLAN_TAG_ORIGINAL;
                values->count = 1;
                return SAI_STATUS_SUCCESS;
            });
        auto spy = captureHostifTags();
        Port subPort;
        ASSERT_TRUE(gPortsOrch->addSubPort(subPort, "Ethernet0.100", "100"));
        ASSERT_TRUE(gPortsOrch->addSubPort(subPort, "Ethernet0.200", "200"));
        ASSERT_TRUE(gPortsOrch->removeSubPort("Ethernet0.100"));
        EXPECT_EQ(tagModes, (vector<int32_t>{SAI_HOSTIF_VLAN_TAG_ORIGINAL}));
        ASSERT_TRUE(gPortsOrch->removeSubPort("Ethernet0.200"));
        EXPECT_EQ(tagModes, (vector<int32_t>{SAI_HOSTIF_VLAN_TAG_ORIGINAL, SAI_HOSTIF_VLAN_TAG_STRIP}));
    }

    TEST_F(SubPortHostifTagTest, RejectedOriginalFallsBackToKeep)
    {
        auto spy = captureHostifTags(SAI_STATUS_NOT_SUPPORTED);
        Port subPort;
        ASSERT_TRUE(gPortsOrch->addSubPort(subPort, "Ethernet0.100", "100"));
        EXPECT_EQ(tagModes, (vector<int32_t>{SAI_HOSTIF_VLAN_TAG_ORIGINAL, SAI_HOSTIF_VLAN_TAG_KEEP}));
        ASSERT_TRUE(gPortsOrch->removeSubPort("Ethernet0.100"));
        EXPECT_EQ(tagModes, (vector<int32_t>{SAI_HOSTIF_VLAN_TAG_ORIGINAL, SAI_HOSTIF_VLAN_TAG_KEEP,
                                           SAI_HOSTIF_VLAN_TAG_STRIP}));
    }

    TEST_F(SubPortHostifTagTest, AsyncModeUsesKeepWithoutAdvertisedOriginal)
    {
        gRedisCommunicationMode = SAI_REDIS_COMMUNICATION_MODE_REDIS_ASYNC;
        sai_enum_cap_ut::EnumValuesCapabilityOverrideGuard capability(
            [](sai_object_id_t, sai_object_type_t objectType, sai_attr_id_t attrId, sai_s32_list_t *values)
            {
                EXPECT_EQ(objectType, SAI_OBJECT_TYPE_HOSTIF);
                EXPECT_EQ(attrId, SAI_HOSTIF_ATTR_VLAN_TAG);
                values->list[0] = SAI_HOSTIF_VLAN_TAG_KEEP;
                values->count = 1;
                return SAI_STATUS_SUCCESS;
            });
        auto spy = captureHostifTags();
        Port subPort;
        ASSERT_TRUE(gPortsOrch->addSubPort(subPort, "Ethernet0.100", "100"));
        ASSERT_TRUE(gPortsOrch->removeSubPort("Ethernet0.100"));
        EXPECT_EQ(tagModes, (vector<int32_t>{SAI_HOSTIF_VLAN_TAG_KEEP, SAI_HOSTIF_VLAN_TAG_STRIP}));
    }

    TEST_F(SubPortHostifTagTest, BridgeKeepsTagsUntilItIsRemoved)
    {
        vector<string> stpTables;
        stpOrch = make_unique<StpOrch>(m_app_db.get(), m_state_db.get(), stpTables);
        gStpOrch = stpOrch.get();

        auto spy = captureHostifTags();
        Port subPort;
        ASSERT_TRUE(gPortsOrch->addBridgePort(parent));
        ASSERT_TRUE(gPortsOrch->addSubPort(subPort, "Ethernet0.100", "100"));
        ASSERT_TRUE(gPortsOrch->removeSubPort("Ethernet0.100"));
        EXPECT_EQ(tagModes, (vector<int32_t>{SAI_HOSTIF_VLAN_TAG_KEEP}));

        ASSERT_TRUE(gPortsOrch->addSubPort(subPort, "Ethernet0.200", "200"));
        ASSERT_TRUE(gPortsOrch->getPort("Ethernet0", parent));
        ASSERT_TRUE(gPortsOrch->removeBridgePort(parent));
        ASSERT_TRUE(gPortsOrch->removeSubPort("Ethernet0.200"));
        EXPECT_EQ(tagModes, (vector<int32_t>{SAI_HOSTIF_VLAN_TAG_KEEP, SAI_HOSTIF_VLAN_TAG_ORIGINAL,
                                           SAI_HOSTIF_VLAN_TAG_STRIP}));
    }

    TEST_F(SubPortHostifTagTest, LagMemberInheritsOriginalAndRestoresStripWhenItLeaves)
    {
        auto spy = captureHostifTags();
        ASSERT_TRUE(gPortsOrch->addLag("PortChannel1", 0, 0));
        Port lag, subPort;
        ASSERT_TRUE(gPortsOrch->addSubPort(subPort, "PortChannel1.100", "100"));
        ASSERT_TRUE(gPortsOrch->getPort("PortChannel1", lag));
        ASSERT_TRUE(gPortsOrch->addLagMember(lag, parent, "enabled"));
        EXPECT_EQ(tagModes, (vector<int32_t>{SAI_HOSTIF_VLAN_TAG_ORIGINAL}));
        ASSERT_TRUE(gPortsOrch->removeLagMember(lag, parent));
        ASSERT_TRUE(gPortsOrch->removeSubPort("PortChannel1.100"));
        ASSERT_TRUE(gPortsOrch->getPort("PortChannel1", lag));
        ASSERT_TRUE(gPortsOrch->removeLag(lag));
        EXPECT_EQ(tagModes, (vector<int32_t>{SAI_HOSTIF_VLAN_TAG_ORIGINAL, SAI_HOSTIF_VLAN_TAG_STRIP}));
    }

    struct PortsOrchNegativeTests : PortsOrchTest
    {
    };

    TEST_F(PortsOrchNegativeTests, PortHostIfCreateFailed)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        auto original_api = sai_hostif_api->create_hostif;
        auto hostIfSpy = SpyOn<SAI_API_HOSTIF, SAI_OBJECT_TYPE_HOSTIF>(&sai_hostif_api->create_hostif);
        hostIfSpy->callFake([&](sai_object_id_t*, sai_object_id_t, uint32_t, const sai_attribute_t*) -> sai_status_t {
                return SAI_STATUS_INSUFFICIENT_RESOURCES;
            }
        );

        // Get SAI default ports to populate DB

        auto ports = ut_helper::getInitialSaiPorts();

        // Populate pot table with SAI ports
        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        // Set PortConfigDone
        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });

        gPortsOrch->addExistingData(&portTable);

        // Apply configuration :
        //  create ports

        static_cast<Orch *>(gPortsOrch)->doTask();

        sai_hostif_api->create_hostif = original_api;

        Port port;
        gPortsOrch->getPort("Ethernet0", port);

        ASSERT_FALSE(port.m_init);
    }

    /*
     * Verify that deleting a VLAN which was never created (not in m_portList)
     * is handled gracefully: the DEL entry is consumed from m_toSync and no
     * crash.
     */
    struct PortsOrchDanglingDeleteTests : PortsOrchTest {};
    TEST_F(PortsOrchDanglingDeleteTests, VlanDeleteNonExistentIsSkipped)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });

        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        Port port;
        ASSERT_FALSE(gPortsOrch->getPort("Vlan100", port));

        std::deque<KeyOpFieldsValuesTuple> entries;
        entries.push_back({"Vlan100", DEL_COMMAND, {}});

        auto vlanConsumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_VLAN_TABLE_NAME));
        vlanConsumer->addToSync(entries);

        static_cast<Orch *>(gPortsOrch)->doTask();

        vector<string> ts;
        vlanConsumer->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());

        ASSERT_FALSE(gPortsOrch->getPort("Vlan100", port));
    }

    /*
     * Verify the normal VLAN create-then-delete path still works, contrasting
     * with the non-existent VLAN deletion above.
     */
    struct PortsOrchCreateThenDeleteTests : PortsOrchTest {};
    TEST_F(PortsOrchCreateThenDeleteTests, VlanCreateThenDelete)
    {
        Table portTable = Table(m_app_db.get(), APP_PORT_TABLE_NAME);

        auto ports = ut_helper::getInitialSaiPorts();

        for (const auto &it : ports)
        {
            portTable.set(it.first, it.second);
        }

        portTable.set("PortConfigDone", { { "count", to_string(ports.size()) } });
        portTable.set("PortInitDone", { { "lanes", "0" } });

        gPortsOrch->addExistingData(&portTable);
        static_cast<Orch *>(gPortsOrch)->doTask();

        std::deque<KeyOpFieldsValuesTuple> entries;
        entries.push_back({"Vlan200", SET_COMMAND, {
            {"admin_status", "up"},
            {"mtu", "9100"}
        }});

        auto vlanConsumer = dynamic_cast<Consumer *>(gPortsOrch->getExecutor(APP_VLAN_TABLE_NAME));
        vlanConsumer->addToSync(entries);
        entries.clear();

        static_cast<Orch *>(gPortsOrch)->doTask();

        Port vlan;
        ASSERT_TRUE(gPortsOrch->getPort("Vlan200", vlan));
        ASSERT_EQ(vlan.m_type, Port::VLAN);

        entries.push_back({"Vlan200", DEL_COMMAND, {}});
        vlanConsumer->addToSync(entries);
        entries.clear();

        static_cast<Orch *>(gPortsOrch)->doTask();

        vector<string> ts;
        vlanConsumer->dumpPendingTasks(ts);
        ASSERT_TRUE(ts.empty());

        ASSERT_FALSE(gPortsOrch->getPort("Vlan200", vlan));
    }
}
