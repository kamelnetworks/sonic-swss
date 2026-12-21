#include <gtest/gtest.h>

#include "orch.h"

#define private public
#include "tamintexperimentorch.h"
#undef private

TEST(TamIntExperimentOrchTest, AclRoleActionsAndProtocol)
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
        SCOPED_TRACE(test.name);
        const auto role = Fixture::parseRoleAction(test.name);
        ASSERT_NE(role, Fixture::RoleAction::Invalid);
        const sai_object_id_t tamInt = 42;
        const auto rule = Fixture::makeAclRule(tamInt, 17, role);
        const auto &attrs = rule.entryAttrs;

        EXPECT_EQ(rule.actions[0], SAI_ACL_ACTION_TYPE_TAM_INT_OBJECT);
        EXPECT_EQ(attrs[3].id, SAI_ACL_ENTRY_ATTR_FIELD_IP_PROTOCOL);
        EXPECT_TRUE(attrs[3].value.aclfield.enable);
        EXPECT_EQ(attrs[3].value.aclfield.data.u8, 17);
        EXPECT_EQ(attrs[3].value.aclfield.mask.u8, 0xff);
        EXPECT_EQ(attrs[4].id, SAI_ACL_ENTRY_ATTR_ACTION_TAM_INT_OBJECT);
        EXPECT_TRUE(attrs[4].value.aclaction.enable);
        EXPECT_EQ(attrs[4].value.aclaction.parameter.oid, tamInt);
        ASSERT_EQ(rule.actionCount, test.tableAction ? 2u : 1u);
        if (test.tableAction)
        {
            EXPECT_EQ(rule.actions[1], test.tableAction);
            EXPECT_EQ(attrs[5].id, test.entryAction);
            EXPECT_TRUE(attrs[5].value.aclaction.enable);
            EXPECT_TRUE(attrs[5].value.aclaction.parameter.booldata);
        }
    }

    EXPECT_EQ(Fixture::parseRoleAction(""), Fixture::RoleAction::Invalid);
    EXPECT_EQ(Fixture::parseRoleAction("replace"), Fixture::RoleAction::Invalid);
}
