import XCTest

/// 0.55 hotfix: role management (Permissions, New role, deleting and assigning roles) is offered
/// only to the owner and to members whose roles grant Manage Roles or Administrator, as the
/// server requires for every one of those requests.
final class RoleManagementRuleTests: XCTestCase {
    func testOnlyOwnerManageRolesOrAdministratorManageRoles() {
        XCTAssertTrue(RoleRule.mayManageRoles(isOwner: true, permissions: 0))
        XCTAssertTrue(RoleRule.mayManageRoles(isOwner: false, permissions: ServerRoleRule.manageRoles))
        XCTAssertTrue(RoleRule.mayManageRoles(isOwner: false, permissions: ServerRoleRule.administrator))
        // A plain member's default permissions (send, read, attach, react) and other moderator bits.
        XCTAssertFalse(RoleRule.mayManageRoles(isOwner: false, permissions: 64 | 128 | 256 | 512))
        XCTAssertFalse(RoleRule.mayManageRoles(isOwner: false, permissions: ServerRoleRule.manageServer), "Manage Server renames; it doesn't manage roles")
        XCTAssertFalse(RoleRule.mayManageRoles(isOwner: false, permissions: InviteRule.manageInvites))
    }

    func testServerSettingsOnlyForRoleManagers() {
        // An admin by Manage Server alone may rename, but gets no Server settings (roles).
        let manageServerOnly = ServerMenuRule.items(role: .admin, channelsKnown: true, mayManageRoles: false)
        XCTAssertTrue(manageServerOnly.contains(.rename))
        XCTAssertFalse(manageServerOnly.contains(.settings))
        XCTAssertTrue(ServerMenuRule.items(role: .admin, channelsKnown: true, mayManageRoles: true).contains(.settings))
        XCTAssertFalse(ServerMenuRule.items(role: .member, channelsKnown: true, mayManageRoles: false).contains(.settings))
        // The owner always manages roles.
        XCTAssertTrue(ServerMenuRule.items(role: .owner, channelsKnown: true, mayManageRoles: false).contains(.settings))
    }

    func testRightsFromRoles() {
        let roles: [ServerRoleRule.Role] = [
            .init(id: "everyone", permissions: 64 | 128 | 256 | 512, isDefault: true),
            .init(id: "mod", permissions: ServerRoleRule.manageRoles, isDefault: false),
            .init(id: "host-helper", permissions: ServerRoleRule.manageServer, isDefault: false),
        ]
        func may(_ mine: [String]) -> Bool {
            RoleRule.mayManageRoles(isOwner: false, permissions: ServerRoleRule.permissions(myRoleIds: mine, roles: roles))
        }
        XCTAssertFalse(may([]))
        XCTAssertFalse(may(["host-helper"]))
        XCTAssertTrue(may(["mod"]))
    }
}
