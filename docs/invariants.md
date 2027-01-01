# Security rules and their tests

[`PLAN.md`](../PLAN.md) section 7 lists the rules that Valet must never break. This
table names the tests that try to break each one. `docs/docs_test.go` fails if a rule
or a test is missing.

Run them all with `make test-db`. The browser test runs with `make test-browser`.

| Rule | In short | Tests |
|---|---|---|
| S1 | Nothing returns a secret value | `internal/vault` `TestSecretMetaHasNoValueFields`; `cmd/valetctl` `TestValueNeverAppears`; `internal/server` `TestDashboardContract` |
| S2 | A fresh data key and nonce for each value | `internal/vault` `TestSealUsesFreshKeyAndNonce`, `TestOpenRejectsTampering` |
| S3 | A ciphertext works only under its own name | `internal/vault` `TestOpenRejectsMovedValue`, `TestKMSSealAndOpenPassTheEncryptionContext` |
| S4 | A value is never a command-line argument | `cmd/valetctl` `TestValueNeverAppears`, `TestReadValue` |
| S5 | Values are zeroed and never logged | `internal/vault` `TestSealOpenZeroDataKeys`; `cmd/valet` `TestLoggerRedactsSecrets` |
| P1 | Only an exact placeholder is replaced | `internal/placeholder` `TestFind`, `TestFill` |
| P2 | Only in the places that the policy allows | `internal/policy` `TestCheck`; `internal/placeholder` `TestFindRefusesForbiddenPlaces` |
| P3 | Only secrets in the client's scope | `internal/policy` `TestUnknownAndForbiddenSecretsLookTheSame`, `TestEmptyScopeAllowsNothing` |
| P4 | Only to the allowed hosts | `internal/policy` `TestCheck`; `internal/proxy` `TestRefusedRequestsNeverReachTheDestination` |
| P5 | Only on the allowed routes | `internal/policy` `TestCheck`, `TestClientRoutes` |
| P6 | No headers that change the destination or method | `internal/policy` `TestCheckHeaders` |
| P7 | No placeholder, no forwarding | `internal/policy` `TestCheck`; `internal/proxy` `TestRefusedRequestsNeverReachTheDestination` |
| P8 | Names with `VALET_` are reserved | `internal/admin` `TestErrors` |
| F1 | Only https, port 443 and a host name | `internal/ssrf` `TestCheckURL` |
| F2 | No internal address | `internal/ssrf` `TestBlockedRanges`, `TestRefusesInternalAnswers` |
| F3 | Connects to the address that was checked | `internal/ssrf` `TestDNSRebinding`, `TestDialsTheCheckedAddress`, `TestCertificateForAnotherNameFails` |
| F4 | Redirects are not followed | `internal/ssrf` `TestRedirectToMetadataIsNotFollowed`; `internal/proxy` `TestRedirectIsReturnedNotFollowed` |
| F5 | No proxy from the environment, and time limits | `internal/ssrf` `TestIgnoresEnvironmentProxyAndChecksTheURL`, `TestTimeouts` |
| R1 | A used key never comes back, in any form | `internal/proxy` `TestRedactEveryFormOfAUsedSecret`, `TestEchoedKeysAreRedacted` |
| R2 | Known key formats are hidden | `internal/proxy` `TestRedactKnownTokenPatterns` |
| R3 | No answer passes without a scan | `internal/proxy` `TestCompressedResponseIsRefused` |
| A1 | Tokens are signed with EdDSA and fully checked | `internal/auth` `TestAccessTokenVerification`, `TestTokenEndpointRefusesBadAssertions` |
| A2 | Identity comes only from the token | `internal/proxy` `TestIdentityComesFirst` |
| A3 | A revoked client is cut off at once | `internal/auth` `TestRevokedClientIsCutOffAtOnce` |
| A4 | Every call needs a new proof from the right key | `internal/auth` `TestAStolenTokenIsUselessWithoutTheKey`, `TestProofIsSingleUse` |
| A5 | A limit per client and minute | `internal/ratelimit` `TestBurst`, `TestBrokenCounterRefuses` |
| A6 | A client assertion works once | `internal/auth` `TestAssertionIsSingleUse` |
| E1 | The helper needs its password | `internal/runner` `TestHelperNeedsItsPassword` |
| E2 | Its CA works only for hosts in the catalog | `internal/runner` `TestCAIsLimitedToCatalogHosts`, `TestLeafOnlyForCatalogHosts` |
| E3 | Other traffic is never decrypted | `internal/runner` `TestOtherHostsAreTunnelled` |
| E4 | The command sees no credential | `internal/runner` `TestCommandSeesNoCredentials` |
| E5 | Valet is called over https | `internal/valeturl` `TestParse`; `sdk/go` `TestNewNeedsHTTPS` |
| E6 | No fallback around Valet | `internal/runner` `TestNeverFallsBackToTheDestination` |
| D1 | The session cookie is locked down | `internal/login` `TestOwnerSignsIn`, `TestSessionsExpire` |
| D2 | Changes need the right origin and CSRF token | `internal/login` `TestChangesNeedOriginAndToken` |
| D3 | A GET changes nothing | `internal/server` `TestReadsChangeNothing` |
| D4 | Sensitive changes need a passkey | `internal/server` `TestOpenAPIMatchesTheServer`; `internal/login` `TestPasskeyCheckOpensTheGateForFiveMinutes`, `TestChecksThatAreRefused`, `TestAddingAPasskeyNeedsProof` |
| D5 | Only the owner can sign in | `internal/login` `TestRefusedLogins` |
| D6 | A strict CSP, and names are text | `internal/browsertest` `TestDashboard` |
| H1 | An approval fits one exact request, once, for 15 minutes | `internal/approval` `TestHash`, `TestApproveThenUseOnce`, `TestDenyAndExpire`; `internal/proxy` `TestAnyChangeAfterApprovalIsRefused` |
| H2 | Approving needs a passkey | `internal/admin` `TestApprovals`; `internal/server` `TestOpenAPIMatchesTheServer` |
| L1 | Every request leaves one entry, without secrets | `internal/proxy` `TestEveryDecisionIsRecordedOnce`, `TestNoRecordMeansNoRequest` |
