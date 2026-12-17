using LagoVista.Core.Exceptions;
using LagoVista.Core.Interfaces;
using LagoVista.Core.Models;
using LagoVista.Core.Validation;
using LagoVista.IoT.Logging.Loggers;
using LagoVista.IoT.Web.Common.Controllers;
using LagoVista.UserAdmin.Interfaces.Managers;
using LagoVista.UserAdmin.Interfaces.REpos.Account;
using LagoVista.UserAdmin.Models.Auth;
using LagoVista.UserAdmin.Models.Users;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using System;
using System.Threading.Tasks;

namespace LagoVista.UserAdmin.Web.Controllers.Auth
{
    [AllowAnonymous]
    public class MagicLinkController : LagoVistaBaseController
    {
        private readonly IMagicLinkManager _magicLinkManager;
        private readonly IAppConfig _appConfig;

        public MagicLinkController(IMagicLinkManager magicLinkManager, IAppConfig appConfig, UserManager<AppUser> userManager, IAdminLogger logger) 
            : base(userManager, logger)
        {
            _magicLinkManager = magicLinkManager ?? throw new ArgumentNullException(nameof(magicLinkManager));
            _appConfig = appConfig ?? throw new ArgumentNullException(nameof(appConfig));
        }

        [HttpPost("/api/auth/securelink/request")]
        public async Task<InvokeResult> RequestMagicLink([FromBody] MagicLinkRequest request)
        {
            var ctx = new MagicLinkRequestContext
            {
                IpAddress = HttpContext?.Connection?.RemoteIpAddress?.ToString(),
                UserAgent = HttpContext.Request?.Headers["User-Agent"].ToString(),
                CorrelationId = HttpContext?.TraceIdentifier
            };

            return await _magicLinkManager.RequestSignInLinkAsync(request, ctx);
        }

        [HttpGet("/api/auth/securelink/consume")]
        public async Task<InvokeResult<AuthenticationResponse>> ConsumeGet([FromQuery] string code, [FromQuery] string returnUrl = null)
        {
            var ctx = new MagicLinkConsumeContext
            {
                Channel = MagicLinkAttempt.Channel_Portal,
                IpAddress = HttpContext?.Connection?.RemoteIpAddress?.ToString(),
                UserAgent = HttpContext.Request?.Headers["User-Agent"].ToString(),
                ReturnUrl = returnUrl
            };

            return await _magicLinkManager.ConsumeAsync(code, ctx);
        }

        [HttpPost("/api/auth/securelink/consume")]
        public async Task<InvokeResult<AuthenticationResponse>> ConsumePost([FromBody] SecureLinkConsumeRequest request)
        {
            var ctx = new MagicLinkConsumeContext
            {
                Channel = request.Channel,
                IpAddress = HttpContext?.Connection?.RemoteIpAddress?.ToString(),
                UserAgent = HttpContext.Request?.Headers["User-Agent"].ToString(),
                ReturnUrl = request.ReturnUrl
            };

            return await _magicLinkManager.ConsumeAsync(request.Code, ctx);
        }

        // A welcome email link may be fetched by security scanners. The GET presents
        // the ceremony only; an explicit form POST consumes the one-time credential.
        [HttpGet("/api/auth/customer-welcome")]
        public IActionResult CustomerWelcome([FromQuery] string code)
        {
            SetWelcomeHeaders();
            if (!IsWelcomeCode(code))
                return WelcomeUnavailable();
            var encoded = System.Net.WebUtility.HtmlEncode(code);
            return Content(WelcomePage(
                "<h1>Welcome to AppTrex!</h1><p>Your team is ready to continue your conversation.</p>" +
                "<form method=\"post\" action=\"/api/auth/customer-welcome\"><input type=\"hidden\" name=\"code\" value=\"" +
                encoded + "\"><button type=\"submit\">Start my journey</button></form>"), "text/html; charset=utf-8");
        }

        [HttpPost("/api/auth/customer-welcome")]
        public async Task<IActionResult> CompleteCustomerWelcome([FromForm] string code)
        {
            SetWelcomeHeaders();
            if (!IsWelcomeCode(code)) return WelcomeUnavailable();
            var result = await _magicLinkManager.ConsumeAsync(code, new MagicLinkConsumeContext
            {
                Channel = MagicLinkAttempt.Channel_Portal,
                ConfirmedWelcome = true,
                IpAddress = HttpContext.Connection.RemoteIpAddress?.ToString(),
                UserAgent = Request.Headers["User-Agent"].ToString()
            });
            if (!result.Successful || result.Result == null ||
                result.Result.AuthenticationState != AuthenticationResponseState.Authenticated)
                return WelcomeUnavailable();
            // Reconcile the browser application session from the proven server cookie before
            // entering the app. The continuation carries only the existing local destination.
            var destination = result.Result.RedirectPage;
            var next = Url.Content(Url.IsLocalUrl(destination) ? destination : CommonLinks.Home);
            return LocalRedirect("/auth/customer-welcome/complete?next=" + Uri.EscapeDataString(next));
        }

        private void SetWelcomeHeaders()
        {
            Response.Headers["Cache-Control"] = "no-store";
            Response.Headers["Referrer-Policy"] = "no-referrer";
            Response.Headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'";
        }

        private static bool IsWelcomeCode(string code)
        {
            if (String.IsNullOrEmpty(code) || code.Length != 43) return false;
            foreach (var c in code)
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_'))
                    return false;
            return true;
        }

        private IActionResult WelcomeUnavailable() => Content(WelcomePage(
            "<h1>Welcome link unavailable</h1><p>This link may have expired or already been used. Sign in to continue with your AppTrex team.</p><p><a href=\"/auth\">Sign in</a></p>"),
            "text/html; charset=utf-8");

        private static string WelcomePage(string content) =>
            "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">" +
            "<title>Welcome to AppTrex</title><style>body{margin:0;background:#f5f7fa;color:#172b3a;font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh}main{max-width:30rem;margin:1rem;padding:2rem;background:white;border-radius:16px;box-shadow:0 4px 24px #182a3b14}h1{font-size:1.9rem}p{line-height:1.5}button{background:#176342;color:white;font:inherit;font-weight:600;padding:.8rem 1.4rem;border:0;border-radius:8px;cursor:pointer}a{color:#176342}</style></head><body><main>" +
            content + "</main></body></html>";

        [HttpPost("/api/auth/securelink/exchange")]
        public async Task<AuthResponse> Exchange([FromBody] SecureLinkExchangeRequest request)
        {
            var ctx = new MagicLinkExchangeContext
            {
                IpAddress = HttpContext?.Connection?.RemoteIpAddress?.ToString(),
                UserAgent = HttpContext.Request?.Headers["User-Agent"].ToString(),
                CorrelationId = HttpContext?.TraceIdentifier
            };

            var userResult = await _magicLinkManager.ExchangeAsync(request.ExchangeCode, ctx);
            throw new NotImplementedException();
        }
    }

    public class SecureLinkConsumeRequest
    {
        public string Code { get; set; }
        public string Channel { get; set; }
        public string ReturnUrl { get; set; }
    }

    public class SecureLinkExchangeRequest
    {
        public string ExchangeCode { get; set; }
    }
}
