namespace ModelContextProtocol.AspNetCore.Authentication;

/// <summary>
/// Represents default values used by MCP authentication.
/// </summary>
public static class McpAuthenticationDefaults
{
    /// <summary>
    /// The default value used for authentication scheme name.
    /// </summary>
    public const string AuthenticationScheme = "McpAuth";

    /// <summary>
    /// The default value used for authentication scheme display name.
    /// </summary>
    public const string DisplayName = "MCP Authentication";

    /// <summary>
    /// The <see cref="Microsoft.AspNetCore.Authentication.AuthenticationProperties.Items"/> key whose value is a
    /// space-delimited list of OAuth scopes to advertise in the <c>WWW-Authenticate</c> header of a challenge or forbid response.
    /// </summary>
    /// <remarks>
    /// When set, this takes precedence over <see cref="McpAuthenticationOptions.ChallengeScopes"/> for that response.
    /// The value should be the full set of scopes the request requires, not only the ones missing from the token.
    /// </remarks>
    public const string ScopeProperty = "scope";
}
