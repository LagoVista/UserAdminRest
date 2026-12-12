using LagoVista.AspNetCore.Identity.Managers;
using LagoVista.Core.Interfaces;
using LagoVista.Core.Models;
using LagoVista.Core.Validation;
using LagoVista.IoT.Logging.Loggers;
using LagoVista.Marketing.Interfaces;
using LagoVista.MediaServices.Interfaces;
using LagoVista.UserAdmin.Interfaces;
using LagoVista.UserAdmin.Interfaces.Managers;
using LagoVista.UserAdmin.Managers;
using LagoVista.UserAdmin.Models.Auth;
using LagoVista.UserAdmin.Models.DTOs;
using LagoVista.UserAdmin.Models.Users;
using LagoVista.UserManagement.Rest;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using NUnit.Framework;
using System.Collections.Generic;
using System.Linq;
using System.Security.Claims;
using System.Threading.Tasks;

namespace LagoVista.UserAdmin.Rest.Tests
{
    [TestFixture]
    public sealed class AdministrativeUserCreationControllerTests
    {
        private const string OrgId = "11111111111111111111111111111111";
        private const string ActorId = "22222222222222222222222222222222";
        private const string TargetId = "33333333333333333333333333333333";

        private static UserServicesController Controller(
            Mock<IAppUserManager> appUsers,
            Mock<IUserRegistrationManager> registration,
            Mock<IOrganizationManager> organizations,
            UserManager<AppUser> userManager)
        {
            var signIn = new Mock<SignInManager<AppUser>>(
                userManager,
                Mock.Of<IHttpContextAccessor>(),
                Mock.Of<IUserClaimsPrincipalFactory<AppUser>>(),
                Options.Create(new IdentityOptions()),
                Mock.Of<ILogger<SignInManager<AppUser>>>(),
                Mock.Of<IAuthenticationSchemeProvider>(),
                Mock.Of<IUserConfirmation<AppUser>>());

            var controller = new UserServicesController(
                appUsers.Object,
                registration.Object,
                Mock.Of<IPendingIdentityManager>(),
                organizations.Object,
                Mock.Of<IUserFavoritesManager>(),
                Mock.Of<ITimeZoneServices>(),
                Mock.Of<IUserManager>(),
                Mock.Of<IAppUserInboxManager>(),
                Mock.Of<IMediaServicesManager>(),
                Mock.Of<ILocalizationService>(),
                Mock.Of<ICustomerManager>(),
                Mock.Of<IAuthenticationLogManager>(),
                Mock.Of<IAppConfig>(),
                Mock.Of<IMostRecentlyUsedManager>(),
                signIn.Object,
                userManager,
                Mock.Of<IAdminLogger>());

            var claims = new List<Claim>
            {
                new Claim(ClaimsFactory.CurrentUserId, ActorId),
                new Claim(ClaimsFactory.CurrentUserName, "Organization administrator"),
                new Claim(ClaimsFactory.CurrentOrgId, OrgId),
                new Claim(ClaimsFactory.CurrentOrgName, "Test organization"),
                new Claim(ClaimsFactory.CurrentOrgNamespace, "testorg")
            };
            controller.ControllerContext = new ControllerContext
            {
                HttpContext = new DefaultHttpContext
                {
                    User = new ClaimsPrincipal(new ClaimsIdentity(claims, "test"))
                }
            };
            return controller;
        }

        private static RegisterUser Request() => new RegisterUser
        {
            Source = UserCreationSource.UserSelfRegistration,
            LoginType = LoginTypes.DeviceOwner,
            AppId = "test-app",
            ClientType = "WEBAPP",
            DeviceId = "test-device",
            Email = "new-user@example.invalid",
            FirstName = "New",
            LastName = "User",
            Password = "Synthetic-Test-Password!"
        };

        private static (Mock<IAppUserManager> AppUsers, Mock<IUserRegistrationManager> Registration,
            Mock<IOrganizationManager> Organizations, UserManager<AppUser> UserManager) CreateMocks()
        {
            var appUsers = new Mock<IAppUserManager>(MockBehavior.Strict);
            var registration = new Mock<IUserRegistrationManager>(MockBehavior.Strict);
            var organizations = new Mock<IOrganizationManager>(MockBehavior.Strict);
            var userManager = new Mock<UserManager<AppUser>>(
                Mock.Of<IUserStore<AppUser>>(), null, null, null, null, null, null, null, null);
            return (appUsers, registration, organizations, userManager.Object);
        }

        [Test]
        public async Task UnauthorizedAdministratorIsRejectedBeforeRegistration()
        {
            var mocks = CreateMocks();
            mocks.AppUsers.Setup(x => x.AuthorizeOrganizationAdministratorAsync(
                    It.Is<EntityHeader>(org => org.Id == OrgId),
                    It.Is<EntityHeader>(user => user.Id == ActorId)))
                .ReturnsAsync(InvokeResult.FromError("Not an organization administrator."));

            var controller = Controller(mocks.AppUsers, mocks.Registration, mocks.Organizations, mocks.UserManager);
            var result = await controller.CreateAuthorizedNewAsync(Request());

            Assert.That(result.Successful, Is.False);
            mocks.Registration.Verify(x => x.CreateUserAsync(It.IsAny<RegisterUser>(), It.IsAny<bool>(), It.IsAny<ExternalLogin>(), It.IsAny<string>()), Times.Never);
            mocks.Organizations.Verify(x => x.AddUserToOrgAsync(It.IsAny<string>(), It.IsAny<string>(),
                It.IsAny<EntityHeader>(), It.IsAny<EntityHeader>(), It.IsAny<bool>()), Times.Never);
        }

        [Test]
        public async Task AuthorizedCreationUsesTrustedOrganizationAndCompletesMembershipBeforeApproval()
        {
            var mocks = CreateMocks();
            var sequence = new List<string>();
            mocks.AppUsers.Setup(x => x.AuthorizeOrganizationAdministratorAsync(
                    It.Is<EntityHeader>(org => org.Id == OrgId),
                    It.Is<EntityHeader>(user => user.Id == ActorId)))
                .ReturnsAsync(InvokeResult.Success);
            mocks.Registration.Setup(x => x.CreateUserAsync(It.IsAny<RegisterUser>(), false, null, null))
                .Callback<RegisterUser, bool, ExternalLogin, string>((request, autoLogin, externalLogin, userId) =>
                {
                    Assert.That(autoLogin, Is.False);
                    Assert.That(request.Source, Is.EqualTo(UserCreationSource.AdminRegister));
                    Assert.That(request.LoginType, Is.EqualTo(LoginTypes.AppUser));
                    Assert.That(request.OrgId, Is.Null);
                    Assert.That(request.InviteId, Is.Null);
                    Assert.That(request.Customer, Is.Null);
                    sequence.Add("create");
                })
                .ReturnsAsync(InvokeResult<CreateUserResponse>.Create(new CreateUserResponse
                {
                    User = EntityHeader.Create(TargetId, "New user")
                }));
            mocks.Organizations.Setup(x => x.AddUserToOrgAsync(OrgId, TargetId,
                    It.Is<EntityHeader>(org => org.Id == OrgId),
                    It.Is<EntityHeader>(user => user.Id == ActorId), true))
                .Callback(() => sequence.Add("membership"))
                .ReturnsAsync(InvokeResult.Success);
            mocks.AppUsers.Setup(x => x.SetApprovedAsync(TargetId,
                    It.Is<EntityHeader>(org => org.Id == OrgId),
                    It.Is<EntityHeader>(user => user.Id == ActorId)))
                .Callback(() => sequence.Add("approve"))
                .ReturnsAsync(InvokeResult.Success);
            var target = new AppUser("new-user@example.invalid", "new-user", "New User") { Id = TargetId };
            mocks.AppUsers.Setup(x => x.GetUserByIdAsync(TargetId,
                    It.Is<EntityHeader>(org => org.Id == OrgId),
                    It.Is<EntityHeader>(user => user.Id == ActorId)))
                .Callback(() => sequence.Add("read"))
                .ReturnsAsync(target);

            var controller = Controller(mocks.AppUsers, mocks.Registration, mocks.Organizations, mocks.UserManager);
            var result = await controller.CreateAuthorizedNewAsync(Request());

            Assert.That(result.Successful, Is.True, result.ErrorMessage);
            Assert.That(sequence, Is.EqualTo(new[] { "create", "membership", "approve", "read" }));
        }

        [Test]
        public async Task FailedMembershipDoesNotApproveOrReadNewAccount()
        {
            var mocks = CreateMocks();
            mocks.AppUsers.Setup(x => x.AuthorizeOrganizationAdministratorAsync(It.IsAny<EntityHeader>(), It.IsAny<EntityHeader>()))
                .ReturnsAsync(InvokeResult.Success);
            mocks.Registration.Setup(x => x.CreateUserAsync(It.IsAny<RegisterUser>(), false, null, null))
                .ReturnsAsync(InvokeResult<CreateUserResponse>.Create(new CreateUserResponse
                {
                    User = EntityHeader.Create(TargetId, "New user")
                }));
            mocks.Organizations.Setup(x => x.AddUserToOrgAsync(OrgId, TargetId, It.IsAny<EntityHeader>(), It.IsAny<EntityHeader>(), true))
                .ReturnsAsync(InvokeResult.FromError("Membership failed."));

            var controller = Controller(mocks.AppUsers, mocks.Registration, mocks.Organizations, mocks.UserManager);
            var result = await controller.CreateAuthorizedNewAsync(Request());

            Assert.That(result.Successful, Is.False);
            mocks.AppUsers.Verify(x => x.SetApprovedAsync(It.IsAny<string>(), It.IsAny<EntityHeader>(), It.IsAny<EntityHeader>()), Times.Never);
            mocks.AppUsers.Verify(x => x.GetUserByIdAsync(It.IsAny<string>(), It.IsAny<EntityHeader>(), It.IsAny<EntityHeader>()), Times.Never);
        }

        [Test]
        public async Task ConflictingOrganizationOrInvitationContextIsRejectedBeforeRegistration()
        {
            var mocks = CreateMocks();
            mocks.AppUsers.Setup(x => x.AuthorizeOrganizationAdministratorAsync(It.IsAny<EntityHeader>(), It.IsAny<EntityHeader>()))
                .ReturnsAsync(InvokeResult.Success);
            var controller = Controller(mocks.AppUsers, mocks.Registration, mocks.Organizations, mocks.UserManager);

            var wrongOrg = Request();
            wrongOrg.OrgId = "44444444444444444444444444444444";
            Assert.That((await controller.CreateAuthorizedNewAsync(wrongOrg)).Successful, Is.False);

            var invite = Request();
            invite.InviteId = "55555555555555555555555555555555";
            Assert.That((await controller.CreateAuthorizedNewAsync(invite)).Successful, Is.False);

            mocks.Registration.Verify(x => x.CreateUserAsync(It.IsAny<RegisterUser>(), It.IsAny<bool>(), It.IsAny<ExternalLogin>(), It.IsAny<string>()), Times.Never);
        }
    }
}
