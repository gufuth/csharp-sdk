using Microsoft.AspNetCore.Authentication;
using ModelContextProtocol.Authentication;

namespace ModelContextProtocol.AspNetCore.Authentication;

/// <summary>
/// Represents options for the MCP authentication handler.
/// </summary>
public class McpAuthenticationOptions : AuthenticationSchemeOptions
{
    /// <summary>
    /// Initializes a new instance of the <see cref="McpAuthenticationOptions"/> class.
    /// </summary>
    public McpAuthenticationOptions()
    {
        // "Bearer" is JwtBearerDefaults.AuthenticationScheme, but we don't have a reference to the JwtBearer package here.
        ForwardAuthenticate = "Bearer";
        Events = new McpAuthenticationEvents();
    }

    /// <summary>
    /// Gets or sets the events used to handle authentication events.
    /// </summary>
    public new McpAuthenticationEvents Events
    {
        get => (McpAuthenticationEvents)base.Events!;
        set => base.Events = value;
    }

    /// <summary>
    /// Gets or sets the URI to the resource metadata document.
    /// </summary>
    /// <remarks>
    /// This URI is included in the WWW-Authenticate header when a 401 response is returned.
    /// When <see langword="null"/>, the handler automatically uses the default
    /// <c>/.well-known/oauth-protected-resource/&lt;resource-path&gt;</c> endpoint that mirrors the requested resource path.
    /// </remarks>
    public Uri? ResourceMetadataUri { get; set; }

    /// <summary>
    /// Gets or sets the protected resource metadata.
    /// </summary>
    /// <remarks>
    /// This contains the OAuth metadata for the protected resource, including authorization servers,
    /// supported scopes, and other information needed for clients to authenticate.
    /// </remarks>
    public ProtectedResourceMetadata? ResourceMetadata { get; set; }

    /// <summary>
    /// Gets or sets the OAuth scopes to advertise in the <c>WWW-Authenticate</c> header of challenge and forbid responses.
    /// </summary>
    /// <remarks>
    /// <para>
    /// When non-empty, a 401 response includes <c>scope="..."</c> so a client knows which scopes to request, and a 403
    /// response includes <c>error="insufficient_scope"</c> with the same <c>scope</c> so a client can step up.
    /// </para>
    /// <para>
    /// List every scope the endpoint requires, not only the ones a particular token is missing. A client that treats the
    /// challenge as the complete set would otherwise step up to a token that lacks scopes it still needs. Clients are
    /// expected to request the union of these scopes and the ones they have already requested.
    /// </para>
    /// <para>
    /// These scopes are sent with every 403 response from this scheme, including one caused by a role or other policy.
    /// If an endpoint can be forbidden for reasons other than scope, leave this empty and supply scopes per response instead.
    /// </para>
    /// <para>
    /// A scope list supplied through <see cref="McpAuthenticationDefaults.ScopeProperty"/> in the
    /// <see cref="Microsoft.AspNetCore.Authentication.AuthenticationProperties"/> passed to challenge or forbid takes
    /// precedence. When no scopes are known, the 401 header is unchanged and a 403 response gets no <c>WWW-Authenticate</c>
    /// header, since the failure may not be caused by a missing scope.
    /// </para>
    /// <para>
    /// The default is empty, which leaves existing responses unchanged.
    /// </para>
    /// </remarks>
    public IList<string> ChallengeScopes { get; set; } = [];
}
