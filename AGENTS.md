# Working on Shield LDAP

## Project and compatibility

Shield LDAP (`maniaba/shield-ldap`) is an MIT-licensed Composer library for
CodeIgniter 4 applications using CodeIgniter Shield. It verifies LDAP or
Active Directory credentials and eligibility, links directory identities to
Shield users, and can provision users, synchronize mapped profiles, and manage
LDAP-backed Shield groups. Shield owns the session, login actions, users,
identities, and group membership. The host application owns routes, views,
authentication settings, directory credentials, and access policy.

- [composer.json](composer.json) defines the supported versions. The current
  constraints are PHP `^8.2`, CodeIgniter `>=4.3.5 <4.5.0 || ^4.5.1`, and
  Shield `^1.4.1`. Keep changes compatible with the declared range and check
  upstream APIs against the versions the change affects.
- The PHP LDAP extension linked against OpenLDAP is needed for the native
  transport. Keep it optional at the Composer level to support applications
  with their own directory implementations.
- The package namespace `Maniaba\ShieldLDAP\` maps to `src/` via PSR-4.
  Keep integration examples in the User Guide and test controllers in
  `tests/_support/`. Run Spark commands from a host CodeIgniter application.

## Repository map

| Location | Responsibility |
| --- | --- |
| [src/Authentication/Authenticators/LDAP.php](src/Authentication/Authenticators/LDAP.php) | Extends Shield's `Session` authenticator. Validates credentials, selects the login path, resolves the Shield user, and starts the session or a pending login action. |
| [src/Config/](src/Config/) | `AuthLDAP` defines opt-in settings and resolves validated connections. `Services` wires the directory, Shield user provider, and workflows. |
| [src/Authentication/LDAP/](src/Authentication/LDAP/) | `LDAPConnection` validates connection options, `LDAPFilter` builds filters, and the directory interfaces and `NativeLDAPDirectory` handle authentication, lookup, and scans. `LDAPUserResolver` extracts immutable IDs and maps profiles. `LDAPIdentityPersistence`, `LDAPLinkService`, and the synchronizers handle local writes. The link, profile sync, and group sync workflows coordinate Spark operations. |
| [src/Commands/](src/Commands/) | `shield:ldap-link` previews, creates, or repairs links. `shield:ldap-sync` previews or applies provisioning and profile updates, with a `--groups-only` mode. |
| [src/Database/Migrations/](src/Database/Migrations/) | CodeIgniter migration for the LDAP group grant tracking table used alongside Shield's schema. |
| [src/Exceptions/](src/Exceptions/) and [src/Language/](src/Language/) | Typed LDAP failure reasons and localized messages. Keep reason values and language keys stable when changing wording. |
| [tests/](tests/), [docs/](docs/), and [.github/workflows/](.github/workflows/) | PHPUnit tests and fixtures, the MkDocs User Guide, and the CI and release workflows. |

## CodeIgniter and Shield conventions

- Use the existing PSR-4 layout and CodeIgniter discovery for services,
  configuration, Spark commands, migrations, and language files. Keep
  `config('AuthLDAP')` so the host can extend the package config in
  `app/Config/AuthLDAP.php`. When adding connection options, document their
  defaults and show which keys must be present for environment overrides.
- Wire implementations in the existing `BaseService` factory and keep
  constructor injection available to callers and tests. Use the configured
  Shield user provider from `auth()->getProvider()` or the explicitly supplied
  provider. Use `service('ldapDirectory')` for the overridable directory.
  Keep lookup, multi-base search, and enumeration as optional capabilities so
  existing directory implementations remain usable.
- Keep `auth('ldap')->attempt()` as the LDAP sign-in entry point and retain
  Shield's `session` alias as the host application's default in examples.
  Preserve Shield's `Result`, login attempt records, events, remember-me
  behavior, logout, and pending login actions. A successful `check()` can
  synchronize local data. A successful `attempt()` can still require a login
  action before the session is fully authenticated.
- Keep Spark argument parsing, output, and exit codes in the existing Shield
  command classes. Put lookup, planning, and writes in the corresponding
  workflow. Preserve preview by default, explicit `--apply`, and nonzero
  exit statuses for conflicts.
- Use timestamped CodeIgniter migrations with `up()` and `down()` for schema
  changes. Respect Shield's configured DB group, table names, and application
  prefixes. Resolve the LDAP grants table through
  `AuthLDAP::getGroupGrantsTable()`. Add a new migration for changes to a
  shipped schema.
- Follow the CodeIgniter coding standard configured in
  [.php-cs-fixer.dist.php](.php-cs-fixer.dist.php). Use
  `declare(strict_types=1);` and the configured Shield LDAP MIT header in PHP
  files, including `.inc` fixtures. Keep types and PHPDoc shapes aligned with
  the data passed through transport and persistence.

## Authentication and data invariants

- LDAP sign-in is opt-in through `AuthLDAP::$enabled`. Preserve connection
  routing through `loginDomains` and `defaultConnection`. Reserved local
  accounts require the configured username and expected Shield user ID, a
  verified local password, and an applicable Shield login action. Directory
  authentication, linking, and synchronization must exclude those accounts.
- Keep LDAPS or StartTLS with certificate verification as the native default.
  Administrative lookup and enumeration require verified TLS. Preserve the
  native credential flow on the selected connection. Find a unique entry
  across the configured search bases, bind as the user, bind again as the
  service account, and recheck eligibility and immutable identity. Reject
  incomplete or ambiguous results and release LDAP resources on failure.
- Use `LDAPFilter::equal()` for runtime assertion values and
  `escapeDnComponent()` when assembling a DN from a runtime naming value.
  Keep attribute names and raw filters in trusted configuration. Keep public
  login errors generic. Keep bind and user passwords out of exceptions, logs,
  debug output, test data captured from real systems, and documentation.
- Resolve accounts by the connection ID and immutable directory ID, such as
  OpenLDAP's `entryUUID` or a normalized Active Directory `objectGUID`.
  Preserve the existing `ldap` identity format in Shield's identity store.
  Use usernames for verified administrative lookup and collision checks.
  Require explicit linking for existing accounts and preserve conflict checks
  when repairing a link.
- Respect provisioning and update flags, the model's allowed fields, and
  Shield activation and ban status. Preserve the independent
  `syncGroupsOnLogin` and `syncProfileOnLogin` options. Provisioning can still
  need mapped profile fields with login-time profile updates disabled. Keep
  account, identity, and group writes on the same database connection when
  they belong to one transaction, and recheck current state on apply.
- Preserve manual Shield group memberships and grants backed by other
  connections. An omitted `groupMappings` leaves group synchronization
  unconfigured. An explicit empty mapping can withdraw this connection's
  grants for eligible users when group synchronization runs. Complete paged
  scans before applying bulk changes. Missing or ineligible directory entries
  retain their local accounts and memberships in the administrative sync modes.

## Tests and documentation

| Change | Checks |
| --- | --- |
| PHP behavior | Run `composer install` as needed and `composer test`. Focus changes with `composer test -- --filter <TestClass>`. The default suite uses directory doubles and in-memory SQLite and needs no live LDAP server. |
| PHP style and analysis | Run `composer cs`, `composer inspect`, and `composer analyze`. `composer cs-fix` applies style fixes. `composer ci` runs these checks in check mode with the default suite. |
| Native LDAP transport | Also run `composer test:ldap` with Docker, OpenSSL, and the CLI LDAP extension. For Active Directory-specific behavior, exercise it in a disposable AD DS or Samba AD domain. |
| User Guide | Update the affected pages under `docs/` and run `mkdocs build --strict` with [requirements-docs.txt](requirements-docs.txt) installed. |

Use the existing CodeIgniter test base classes in `tests/`. Use
`DatabaseTestCase` for Shield persistence and the feature tests in
`tests/Controllers/` for application routes, sessions, and login actions.
Place live directory cases in `tests/Authentication/LDAP/Integration/`.
Include regression tests for behavior changes at the affected entry point.
See the [Testing guide](docs/references/testing.md) and the
[Shield compatibility matrix](.github/shield-versions.json).

Update installation, configuration, CLI, or diagnostics documentation when
the corresponding public behavior changes. Keep new or renamed User Guide
pages wired into [mkdocs.yml](mkdocs.yml) and update links to moved content.
Use synthetic directory names, users, and credentials in examples and tests.

## Git and pull requests

- Branch from `develop` and target `develop` for development PRs. `main` is
  the release branch. Follow [CONTRIBUTING.md](CONTRIBUTING.md) for releases.
- Keep the diff focused and preserve unrelated local work. Leave generated
  dependencies, test artifacts, local IDE settings, and the ignored
  `composer.lock` out of commits.
- Run routine commands and make reversible changes needed for the task
  without additional confirmation. Before deleting files or data, running
  destructive Git commands such as `git reset --hard`, `git clean`, or
  force-pushing, or taking another irreversible action, describe the action,
  purpose, and consequences and obtain explicit approval for its scope.
  Honor approval already given for that scope. Apply the same rule across
  tools and equivalent commands.
- Explain the change and list the checks actually run in the PR. Report any
  relevant checks that could not run.

## Upstream references

- [CodeIgniter 4 Composer packages](https://codeigniter4.github.io/userguide/extending/composer_packages.html)
- [CodeIgniter 4 modules](https://codeigniter4.github.io/userguide/general/modules.html)
- [CodeIgniter 4 services](https://codeigniter4.github.io/userguide/concepts/services.html)
- [CodeIgniter 4 Spark commands](https://codeigniter4.github.io/userguide/cli/cli_commands.html)
- [CodeIgniter 4 migrations](https://codeigniter4.github.io/userguide/dbmgmt/migration.html)
- [Shield authentication](https://shield.codeigniter.com/latest/references/authentication/authentication/)
- [Shield user providers](https://shield.codeigniter.com/latest/customization/user_provider/)
- [Shield LDAP web sign-in guide](docs/quick_start_guide/using_ldap_auth.md)
