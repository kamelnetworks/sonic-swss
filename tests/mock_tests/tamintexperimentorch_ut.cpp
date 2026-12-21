#include <gtest/gtest.h>

#include "orch.h"

#define private public
#include "tamintexperimentorch.h"
#undef private

TEST(TamIntExperimentOrchTest, AclRoleActionsAndOptionalProtocol)
{
    using Fixture = TamIntExperimentOrch;
    struct Case
    {
        const char *name;
        int32_t tableAction;
        sai_attr_id_t entryAction;
    };
    const Case cases[] = {
        {"none", 0, 0},
        {"insert", SAI_ACL_ACTION_TYPE_INT_INSERT, SAI_ACL_ENTRY_ATTR_ACTION_INT_INSERT},
        {"delete", SAI_ACL_ACTION_TYPE_INT_DELETE, SAI_ACL_ENTRY_ATTR_ACTION_INT_DELETE},
    };

    for (const auto &test : cases)
    {
        for (const bool tableRole : {false, true})
        {
            for (const int32_t protocol : {-1, 0, 6, 17})
            {
                SCOPED_TRACE(::testing::Message() << test.name << ", table role=" << tableRole
                                                  << ", protocol=" << protocol);
                const auto role = Fixture::parseRoleAction(test.name);
                ASSERT_NE(role, Fixture::RoleAction::Invalid);
                const sai_object_id_t tamInt = 42;
                const auto rule = Fixture::makeAclRule(tamInt, protocol, role, tableRole);
                const auto &attrs = rule.entryAttrs;

                EXPECT_EQ(rule.actions[0], SAI_ACL_ACTION_TYPE_TAM_INT_OBJECT);
                ASSERT_EQ(rule.actionCount, tableRole && test.tableAction ? 2u : 1u);
                if (rule.actionCount == 2)
                {
                    EXPECT_EQ(rule.actions[1], test.tableAction);
                }

                ASSERT_EQ(rule.entryAttrCount, 4u + (protocol >= 0 ? 1u : 0u) +
                                               (test.entryAction ? 1u : 0u));
                size_t next = 3;
                if (protocol >= 0)
                {
                    const auto &match = attrs[next++];
                    EXPECT_EQ(match.id, SAI_ACL_ENTRY_ATTR_FIELD_IP_PROTOCOL);
                    EXPECT_TRUE(match.value.aclfield.enable);
                    EXPECT_EQ(match.value.aclfield.data.u8, protocol);
                    EXPECT_EQ(match.value.aclfield.mask.u8, 0xff);
                }

                const auto &binding = attrs[next++];
                EXPECT_EQ(binding.id, SAI_ACL_ENTRY_ATTR_ACTION_TAM_INT_OBJECT);
                EXPECT_TRUE(binding.value.aclaction.enable);
                EXPECT_EQ(binding.value.aclaction.parameter.oid, tamInt);
                if (test.entryAction)
                {
                    const auto &action = attrs[next];
                    EXPECT_EQ(action.id, test.entryAction);
                    EXPECT_TRUE(action.value.aclaction.enable);
                    EXPECT_TRUE(action.value.aclaction.parameter.booldata);
                }
            }
        }
    }

    EXPECT_EQ(Fixture::parseRoleAction(""), Fixture::RoleAction::Invalid);
    EXPECT_EQ(Fixture::parseRoleAction("replace"), Fixture::RoleAction::Invalid);
}
