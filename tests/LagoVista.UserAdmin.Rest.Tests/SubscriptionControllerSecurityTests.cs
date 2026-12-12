using LagoVista.AspNetCore.Identity.Managers;
using LagoVista.Core.Models;
using LagoVista.IoT.Logging.Loggers;
using LagoVista.UserAdmin.Interfaces.Managers;
using LagoVista.UserAdmin.Models.Orgs;
using LagoVista.UserAdmin.Models.Users;
using LagoVista.UserAdmin.Rest;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Moq;
using NUnit.Framework;
using System.Collections.Generic;
using System.Security.Claims;
using System.Threading.Tasks;

namespace LagoVista.UserAdmin.Rest.Tests
{
    [TestFixture]
    public sealed class SubscriptionControllerSecurityTests
    {
        private const string OrgId = "11111111111111111111111111111111";
        private const string UserId = "22222222222222222222222222222222";

        private static SubscriptionController CreateController(Mock<ISubscriptionManager> subscriptions)
        {
            var users = new Mock<UserManager<AppUser>>(
                Mock.Of<IUserStore<AppUser>>(), null, null, null, null, null, null, null, null);
            var signIn = new Mock<SignInManager<AppUser>>(
                users.Object, Mock.Of<IHttpContextAccessor>(), Mock.Of<IUserClaimsPrincipalFactory<AppUser>>(),
                Options.Create(new IdentityOptions()), Mock.Of<ILogger<SignInManager<AppUser>>>(),
                Mock.Of<IAuthenticationSchemeProvider>(), Mock.Of<IUserConfirmation<AppUser>>());
            var controller = new SubscriptionController(subscriptions.Object, users.Object, Mock.Of<IAdminLogger>());
            var claims = new List<Claim>
            {
                new Claim(ClaimsFactory.CurrentUserId, UserId),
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

        [Test]
        public async Task AddSubscriptionPassesOrganizationBeforeUser()
        {
            var manager = new Mock<ISubscriptionManager>(MockBehavior.Strict);
            var subscription = new Subscription { Name = "Test subscription" };
            manager.Setup(x => x.AddSubscriptionAsync(subscription,
                    It.Is<EntityHeader>(org => org.Id == OrgId),
                    It.Is<EntityHeader>(user => user.Id == UserId)))
                .ReturnsAsync(LagoVista.Core.Validation.InvokeResult.Success);

            var result = await CreateController(manager).AddHostAsync(subscription);

            Assert.That(result.Successful, Is.True);
            manager.VerifyAll();
        }

        [Test]
        public async Task SubscriptionReadUsesExplicitOrganizationAdministratorManagerBoundary()
        {
            var manager = new Mock<ISubscriptionManager>(MockBehavior.Strict);
            var id = new GuidString36("11111111-1111-1111-1111-111111111111");
            manager.Setup(x => x.GetSubscriptionForOrganizationAdminAsync(id,
                    It.Is<EntityHeader>(org => org.Id == OrgId),
                    It.Is<EntityHeader>(user => user.Id == UserId)))
                .ReturnsAsync(new Subscription { Id = id, OwnerOrganization = EntityHeader.Create(OrgId, "Test organization") });

            var result = await CreateController(manager).GetSubscriptionAsync(id);

            Assert.That(result.Model, Is.Not.Null);
            manager.VerifyAll();
        }
    }
}
