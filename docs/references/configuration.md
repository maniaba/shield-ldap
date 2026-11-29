# Configuration Reference

Define LDAP settings in **app/Config/AuthLDAP.php**. Each entry in
`$connections` is an array of options for one directory. The array key becomes
the connection ID. See the [configuration guide](../getting_started/configuration.md)
for complete Active Directory and OpenLDAP examples.

## AuthLDAP

| Property | Default | Description |
| --- | --- | --- |
| `$enabled` | `false` | Enables password sign-in through the LDAP authenticator. |
| `$defaultConnection` | `''` | Selects a connection for login identifiers without a mapped UPN suffix. |
| `$connections` | `[]` | Directory settings keyed by connection ID. Use 1 to 64 ASCII letters, digits, underscores, or hyphens. Start with a letter or digit. |
| `$loginDomains` | `[]` | Maps lowercase UPN suffixes to connection IDs. The full submitted identifier is still used for the directory search. |
| `$localAccounts` | `[]` | Maps reserved login identifiers to Shield user IDs for [hybrid login](../guides/user_management.md#local-ldap-and-hybrid-login). Identifiers are matched case-insensitively. |
| `$tables` | `['ldap_group_grants' => 'shield_ldap_group_grants']` | Fallback name for the LDAP grant tracking table. The same key in `Config\Auth::$tables` takes precedence. |

The default config builds and validates a connection when `getConnection()`
is called. Use `connectionIds()` to list configured IDs.

## Connection Options

| Option | Default | Description |
| --- | --- | --- |
| `hosts` | Required | Ordered list of 1 to 10 hostnames or IP addresses. Specify IPv6 addresses without brackets. |
| `baseDn` | Required | Root DN of the directory as a string. |
| `bindDn` | Required | DN of the read-only lookup account. |
| `bindPassword` | Required | Nonempty service-account password. Use an [environment override](../getting_started/configuration.md#environment-overrides) or an [application-owned provider](diagnostics.md#custom-connection-providers). |
| `encryption` | `'ldaps'` | Use `'ldaps'` or `'starttls'`. |
| `verifyCertificate` | `true` | Verifies the server certificate chain and hostname. Set to `false` only for [local StartTLS testing](../getting_started/configuration.md#local-tls-testing). |
| `port` | `null` | Integer from 1 to 65535. With `null`, LDAPS uses 636 and StartTLS uses 389. |
| `connectTimeout` | `5` | Network connection timeout in seconds, from 1 to 60. |
| `searchTimeout` | `5` | LDAP operation and search time limit in seconds, from 1 to 60. |
| `userBaseDn` | `null` | A single DN or an ordered list of 1 to 10 DNs for user lookups. With `null`, lookups use `baseDn`. See [Multiple Search Bases](../getting_started/configuration.md#multiple-search-bases). |
| `loginFilter` | `'(objectClass=person)'` | Trusted LDAP filter for the initial user lookup. |
| `loginAttributes` | `['uid']` | List of 1 to 10 LDAP attributes accepted as a login identifier. The directory evaluates equality using its schema rules. |
| `externalIdAttribute` | `'entryUUID'` | Immutable, single-valued LDAP attribute used to link the Shield user. Use `objectGUID` for Active Directory. |
| `profileAttributes` | `[]` | Map of writable Shield user fields to single-valued directory attributes. Map `username` when provisioning users. |
| `identityAttributes` | `[]` | Map of metadata keys to single-valued LDAP attributes stored in the linked identity's `extra`. See [Synchronize LDAP identity attributes](../guides/user_management.md#synchronize-ldap-identity-attributes). |
| `groupMappings` | `null` | Map from existing Shield group keys to full LDAP group DNs on this connection. An empty array withdraws prior grants when group synchronization runs. `null` disables group management. See [Map LDAP Groups to Shield Groups](../getting_started/configuration.md#map-ldap-groups-to-shield-groups). |
| `syncGroupsOnLogin` | `true` | Checks mapped group membership and updates Shield grants during LDAP sign-in. Set to `false` to leave these updates to the group-only Spark command. |
| `syncProfileOnLogin` | `true` | Allows synchronization of mapped profile and identity attributes for existing users during LDAP sign-in when `updateProfile` is enabled. Provisioning uses the mappings when enabled. The Spark command uses `updateProfile` independently. |
| `provisionUsers` | `false` | Creates a Shield user during successful LDAP sign-in or [directory synchronization](../commands/ldap-sync.md) when there is no existing link. |
| `eligibilityFilter` | `'(objectClass=*)'` | Additional trusted filter evaluated after password verification at sign-in and combined with `loginFilter` during synchronization. |
| `updateProfile` | `true` | Updates mapped profile and identity attributes on existing linked users during sign-in profile synchronization and `shield:ldap-sync`. When `false`, mappings apply only on provisioning. |

Keep endpoints in a connection within one logical directory and apply equivalent
access policies on every endpoint. The native transport tries endpoints in the
listed order during connection setup. An unavailable endpoint or a timeout can
advance to the next endpoint. Certificate verification failures stop the
operation. After the initial service bind, the user lookup, password
verification, and eligibility check stay on that endpoint. See
[Troubleshooting](../guides/troubleshooting.md) for common connection errors.

## Login and Eligibility Filters

The initial lookup combines `loginFilter` with an OR of escaped equality tests
for every entry in `loginAttributes`. When multiple search bases are configured,
the native transport identifies a single match across the bases on the same
endpoint. If overlapping searches return the same DN and immutable ID, they
count as one match. Distinct matches and incomplete searches prevent sign-in.
The transport then verifies the password and checks the original lookup filter
and `eligibilityFilter` against the same immutable directory identity.

See [Login Eligibility](../guides/login_eligibility.md) for Active Directory
and OpenLDAP examples, including disabled accounts and group membership.

### Building Filters

`LDAPFilter::validate()` checks syntax, a maximum of 16,384 bytes, and up to
32 nested expressions. Use [directory diagnostics](diagnostics.md) to check
server-side schema, matching rules, and attribute access. See
[Building Filters in Application Code](../guides/login_eligibility.md#building-filters-in-application-code)
for examples using runtime values and DN components.
