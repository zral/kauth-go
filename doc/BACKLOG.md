# Backlog

**Hva dette er:** én liste over arbeid som faktisk gjenstår, med eier og hvorfor det venter. Oppdateres som del av feature-lifecycle.

**Hva dette ikke er:** en beslutningslogg. *Hvorfor* noe er bestemt står i [ARCHITECTURE_DESIGN_NOTES.md](ARCHITECTURE_DESIGN_NOTES.md). Faser, risikoregister og estimater står i [ROADMAP.md](ROADMAP.md). Ved motstrid er ADN-en fasit.

Sist gjennomgått: 2026-10-19

---

## Neste (rekkefølge)

| # | Sak | Hvorfor | Ref |
|---|-----|---------|-----|
| 1 | **007 Akutt sikkerhetsherding** (Fase 0) | Ett-klikks kjede fra lenke til admin-overtakelse i prod (K1+K2). Tilgangskrav nulles stille ved admin-lagring (H1) | ROADMAP §2.1–2.2 |
| 2 | Beslutning B1–B6 | Blokkerer analyse for Fase 1–2 | ROADMAP §4 |
| 3 | ~~010 Herd eksisterende flyter, del 3 (Fase 1): `aud`/`jti` på alle tokens (H5)~~ | ✔ I prod 2026-10-14. Klientene krever `aud` i egne leveranser (se Senere) | ADN 12 |
| 4 | 011 Stabil identitet og 012 Admin-identitet (Fase 2) | ✔ 011 i prod 2026-10-15 (tag `011`). ✔ 012 i prod 2026-10-15 (tag `012`): frakobling, e-postendring, e-postepoke, admin-binding, recovery | ADN 13, ADN 14 |
| 5 | ~~019 Logg inn med GitHub~~ | ✔ I prod 2026-10-17 (tag `019`). Egen OAuth-flyt (`/github-login`, `/github-callback`) med PKCE, identitet = numerisk GitHub-ID, e-post bare når primær og verifisert, aldri admin. Av for alle tjenester til OAuth App og hemmelighet er satt opp (README «Setting up GitHub») | ADN 21 |
| 6 | ~~Språklenkene på `/login` gjentar ukjent `error`-tekst~~ | ✔ I prod 2026-10-19 (tag `021`), sammen med slug-ID, validert `callback_url`, første oppføring på `/dispatch` nivå 2–5, SMTP-mock bare med http og trimmet base-URL. Gjelder også `/magic-login`, bekreftelsessiden og invitasjonen. Opprinnelig: | Eval 2026-10-18: scenario 019/30 (S9.12) feiler. Lenkene for språkvalg tar med hele query-strengen, så `?error=<fritekst>` havner escapet i HTML-en. Ikke injeksjon, men bryter regelen om lukket mengde feilkoder. Trolig fra 020 F1 (ny innloggingsside) | 019/30, ADN 21 |
| 7 | ~~022 E-post med klikkbar knapp (PR #9)~~ | ✔ I prod 2026-12-02 (tag `022`). Multipart med knapp og synlig lenke, `From` via `net/mail` (lukker CRLF-injeksjon via `email_from_name`), foldede hoder, 7-bit. Brevo skriver om knappelenken (sporing godtatt) | ADN 23 |

## DSF-modenhet (vurdert 2026-10-18)

kauth-go er på nivå med vinkjeller, men sterkest på eval: 82 eval-steg, 14 av 79 verdikter
AVVIST, så det er scenarioene som avgjør om noe er ferdig. 13 holdout-scenarioer,
`require-scenarios.sh`, `check-phase-ak.sh` og CI med `-race`. Det som skiller fra full
mørk fabrikk, er under.

| # | Sak | Hvorfor | Ref |
|---|-----|---------|-----|
| DSF1 | **Driveren brukes ikke** | Driveren finnes (i dsf-pluginen), men loggen har 0 driver-steg: 14 features er kjørt autonomt i én lang økt. Med `lifecycle-run.sh` får hvert steg fersk kontekst, egen fase-logg og stegrapport (synlig på DSF-tavlen), og kost per steg kan måles | `${CLAUDE_PLUGIN_ROOT}/bin/lifecycle-run.sh` |
| DSF2 | ~~**`.claude/` er gitignored**~~ | ✔ Løst 2026-10-18 ved migrering til dsf-pluginen: konfig, tillegg og egne skills er versjonert, kjernen kommer fra pluginen. | `.gitignore` |
| DSF3 | ~~**Implementer-agenter logges som `unidentified`**~~ | ✔ Løst i DSF-kjernen: `agent_taxonomy` klassifiserer implementer og rework fra beskrivelsen. Sjekk at andelen faller etter neste feature. | `.claude/hooks/lifecycle-subagent-hook.sh` |
| DSF4 | ~~**Deploy logges ikke fast**~~ | ✔ Løst i DSF-kjernen: feature-lifecycle har et fast `--phase deploy`-steg. | `.claude/hooks/lifecycle-event.sh` |

`model_pricing.py` fikk 5.5-modellene 2026-10-18; loggen hadde 1052 rader med `cost_unknown_model` før det.

## Senere

| Sak | Hvorfor den venter | Ref |
|-----|--------------------|-----|
| wspekto: send `service` på Google/MS-knappene i login.html, deretter håndhev L4 | L4 logges fra 007. Å håndheve før dette er rettet ville brukket Google-login for wspekto | ROADMAP L4, ADN 9 |
| CORS for `klarsyn.net` og `klarsyn.lilleklo.work` | Refresh fra disse vertene feiler i dag. Først avklares det om de skal refreshe fra nettleser | ROADMAP H7 |
| `callback_url` godtar `http` mot loopback også i prod | Lagt inn for eval og dev (021, PO-betingelse). Bare admin kan registrere slike adresser, men en lokal prosess på maskinen kan da ta imot tokens. Vurder å kreve https når `KAUTH_INSECURE_COOKIES` er av (021 F2, code review M1) | ADN 22 |
| `KAUTH_ISSUER` med avsluttende `/` gir `//` i discovery-endepunktene | Issuer trimmes bevisst ikke (må matche `iss` i utstedte tokens eksakt), og endepunktene bygges fra den. Prod har ingen avsluttende `/`. Vurder oppstartsfeil i stedet for trimming (021 eval S4.10) | ADN 22 |
| Generiske feilmeldinger til klient | `err.Error()` fra JWT-validering og SQLite sendes til klienten, bl.a. i `microsoft.go` og admin-middleware (007 F1, security review U2) | ROADMAP M7 |
| Plant `redirect_uri`-cookien bare når den er gyldig for tjenesten (google.go, login.html) | Ufarlig etter F3, men det er selve inngangen til redirect på tvers av tjenester (007 F3, security S1) | ROADMAP L4 |
| Rotering av per-tjeneste OAuth-credentials | **Løst (017).** Hemmeligheten ligger i `.env` bak en `KAUTH_SVC_*`-referanse; rotasjon er `.env` + restart | ROADMAP M12, ADN 19 |
| Dropp `google_client_secret` og `microsoft_client_secret` | Står tomme etter flyttingen i 017 (kolonnene beholdt som rollback). Droppes i 018 | ADN 19 |
| Policyfelter (`allow_magic_link`, `allowed_providers`, `require_federated_login`) | Utsatt fra 017 til en tjeneste ber om det | ROADMAP Fase 5 |
| JWKS-refetch ved ukjent `kid` hos klientene | pov m.fl. henter ikke JWKS på nytt ved ukjent `kid`, så rotasjon må vente ut cachen. Klientenes kode, ikke kauth | ADN 19, doc/KEY_ROTATION.md |
| Rate limit og dummy-bcrypt på `/do-login`, eller fjern passordkoden helt (B4) | Når `KAUTH_PASSWORD_LOGIN_ENABLED=true` gjelder fortsatt: ingen rate limit og et timing-orakel for brukeroppregning. Bryteren står av i prod (007 F6, security M1) | ROADMAP M10, B4 |
| Strip standardport og konverter IDN i `KAUTH_CORS_ORIGINS` | `https://a.example:443` og Unicode-verter godtas, men matcher aldri det nettleseren sender (007 F7, code review S-b) | ROADMAP H7 |
| Begrens audit-rader fra gjentatte `/dispatch`-kall | En autentisert bruker kan generere mange audit-rader via gjentatte `/dispatch`-kall (`redirect_service_mismatch`). Vurder rate limit eller dedup. Gjelder også `dispatch_aud_mismatch`, `dispatch_token_stale` og fra 013 `dispatch_subject_mismatch` og `dispatch_subject_check_skipped` på nivå 1–5 (007 F9, 010 F3 M2) | — |
| Sterkere kilde-autentisering for `CF-Connecting-IP` | Loopback-tillit betyr at lokale prosesser på boksen kan sette klient-IP. Vurder unix-socket eller delt hemmelighet fra cloudflared (007 F10) | — |
| vinkjeller: del refresh på tvers av faner (Web Locks/single-flight, som klarsyn) | Samtidige refresh fra flere faner gir reuse, og etter 008 logger det ut begge parter (008 F2, ADN 10 pkt 5) | ROADMAP H6 |
| Overvåk W1-utløseren: reuse med `gap_s ≤ 2`, samme IP og UA | Slår den til, revurder idempotensvindu for samtidig refresh. Ellers ingen tiltak (008, ADN 10 pkt 5) | ROADMAP H6 |
| Theming av e-post (knappefarge og logo per tjeneste) | 022 bruker fast `#2563eb`. Krever at tjenestens farger går inn i `mail`-pakken. Ingen har bedt om det (022, PO) | ADN 23 |
| Valider `email_from_name` i admin (maks 64 runer, ingen kontrolltegn) | Ufarlig ved sending etter 022 (encodet og foldet), men uten lengdegrense kan et svært langt navn gi en hodelinje over 998 byte og stoppe e-post for tjenesten (022 F2, security S1) | ADN 23 |
| ASCII-tekst som ligner encoded-words i `providerName` dekodes av e-postklienten | `mime.QEncoding.Encode` lar `=?utf-8?q?x?=` i et ASCII-emne stå urørt, så mottakeren viser dekodet tekst. Bare visning, bare admin-satt navn (022 F2, code review) | ADN 23 |
| Audit-volum fra gjentatte presentasjoner av revokerte tokens | Hver presentasjon logger `refresh_token_revoked_presented`. Vurder rate limit eller dedup (008 F3) | — |
| Legacy token-i-URL av-bryter per tjeneste (B3) | Står i ROADMAP Fase 1, men ble ikke tatt i 008–010. Av som default for nye tjenester. Fjernes når alle klienter er på code+PKCE | ROADMAP M1, B3 |
| CORS-allowlist per tjeneste, avvis cookie-refresh uten `Origin` | Står i ROADMAP Fase 1. I dag er allowlisten global (`KAUTH_CORS_ORIGINS`). Origin-sjekken før rotasjon finnes, men mot den globale listen | ROADMAP H7 |
| Fase 5–6 | Fase 4 (015) er ferdig. Fase 5 er neste | ROADMAP §5 |
| Trekk rutebyggingen ut av `main.go` | E2E-testen bygger sin egen ruter, så den kan avvike fra `main.go`. Skal flyttes til en funksjon begge bruker (018 F4) | ADN 20 |
| Ekstern revisjon | Bestilles når Lars vil. Pakke: [AUDIT_SCOPE.md](AUDIT_SCOPE.md) | ROADMAP Fase 6 |
| `v1.0.0`-tag | Etter ekstern revisjon, satt av eier. Utkast i `CHANGELOG.md` | ROADMAP Fase 6 |
| Upstream PKCE og discovery-/JWKS-cache for Google og Microsoft | Verken Google eller Microsoft bruker PKCE i dag (FEATURES sa det en periode). Fra 015 finnes `idp.PKCEVerifier` og en låst klient med discovery- og JWKS-cache, og begge kan gjenbrukes. Krever at Google- og MS-flytene flyttes over til den nye klienten | ADN 16, ADN 17 |
| Callback sjekker ikke at `auth_google`/`auth_microsoft` fortsatt er på | Slås metoden av etter at innloggingen er startet, fullføres den. Vindu på inntil 10 minutter (state-levetiden). Lav (014 D16) | ADN 16 |
| JWKS for Microsoft hentes på nytt ved hver innlogging | `oidc.NewRemoteKeySet` lages per kall. Løses sammen med raden over: bruk `idp`-registerets cache og klient (014 F3, code review S4) | ADN 16, ADN 17 |
| Testene bruker `resolver`/`aud` direkte på `MicrosoftHandlers` | Feltene brukes bare av tester etter 014 F6. Flytt testene til `fed`, så feltene kan fjernes (014 F6, code review S1) | ADN 16 |
| Throttling av JWKS-refetch ved ukjent `kid` | Et id_token med ukjent `kid` gir én JWKS-henting per innloggingsforsøk (1:1, ingen forsterkning), og bare leverandøren selv kan utløse det, siden bare back-channel-tokens verifiseres. Legg på en minste avstand mellom hentinger per leverandør (015 eval T6.8, F3 security M2) | ADN 17 |
| ~~Admin-UI for generiske leverandører, tilordning og eksplisitt kobling~~ | ✔ Løst i 016: leverandørside, tilordning per tjeneste uten omstart og koblingsinvitasjon. Admin-skriv mot leverandørradene og kryptering av hemmeligheter gjenstår (017) | ROADMAP Fase 5, ADN 17, ADN 18 |
| ~~Admin-visningen av identiteter viser bare «oidc», ikke leverandørnavnet~~ | ✔ Løst i 016 F3: navn fra `identity_providers`, «ukjent leverandør» når raden er borte | ADN 17, ADN 18 |
| `/api/me` sjekker ikke `aud` | Et access-token for én tjeneste godtas av `/api/me` uansett `aud` (017 eval T5.9U). Vurder å kreve at `aud` er en kjent tjeneste | ADN 12 |
| ~~`-race` i CI~~ | ✔ Løst i 018: `go test -race` kjører i CI-jobben `test` | ROADMAP Fase 6, ADN 20 |
| `NormalizeEmail` bretter unicode også for andre flyter | U+212A (Kelvin) blir `k`, så en adresse kan treffe en annen brukers. Generisk OIDC krever ren ASCII for tillit (015 F4, A1). Vurder samme krav for Google, Microsoft og admin-endring av e-post | ADN 17 |
| Nyregistrering via føderert innlogging auditeres ikke som `identity_linked` | Auto-registrering skriver bruker og identitet uten audit-rad for koblingen. Gjelder alle føderte metoder (015 eval T2.11) | ADN 13 |
| Logg ved oppstart når en tidligere avvist leverandør med tilordning blir lastet | Etter omstart kan en leverandør som før ble avvist, plutselig bli aktiv for tjenestene den er tilordnet. Oversiktssiden viser det, men loggen sier ingenting (016 F3, security S2) | ADN 18 |
| RFC 2047-koding av e-postemne | Emnet med ikke-ASCII-tegn sendes uten koding, også i magic link. CR/LF fjernes (016 F4, security S2) | ADN 18 |
| Språk i invitasjonsmail følger admin | Verken tjeneste eller bruker har språkfelt, så mailen følger admins `Accept-Language` (PD13). Legg til språkfelt på tjeneste eller bruker (016 F4) | ADN 18 |
| ~~`-race` for `ForService`-låsen i CI~~ | ✔ Løst i 018: dekket av `-race` i CI | ROADMAP Fase 6, ADN 20 |
| Apple Sign In | Løpende kostnad. Kommer som adapter etter Fase 4 ved dokumentert behov | ADN 7 |
| LinkedIn m.fl. | Kan dekkes av generisk OIDC (Fase 4) når leverandøren støtter OIDC. GitHub gjør ikke det og har egen flyt (019, ADN 21) | ROADMAP §5 |
| Rate limit på fødererte callbacks | `/callback`, `/ms-callback`, `/github-callback` og `/idp/{slug}/callback` er uautentiserte offentlige endepunkter. State og cookie kreves, men det er ingen rate limit. Vurder dem samlet (019 F3, security S2) | ADN 21 |
| Admin varsler ikke når GitHub er på uten client id eller hemmelighet | Bare oppstartsloggen sier fra. Vurder en advarsel på tjenesteskjemaet og i listen (019 F4, code review S4) | ADN 21 |
| Deaktivert bruker på tjeneste med auto-register gir `login_failed` i stedet for `access_denied` | Uventet feilkode, ufarlig (008 F10 S2). Gjelder også GitHub: ukjent identitet med e-post til deaktivert bruker gir `reason=user_conflict` (019 eval, T4.15) | — |
| Audit for «ingen konto», policybrudd og DB-feil i vanlig gren av Google- og Microsoft-flyten | Auditeres ikke i dag (008 F10 S3). Etter 014 er det ett sted å gjøre det: `federatedLogin.finish` | ADN 16 |
| OIDC-klient i authorization_code-flyten mister `oidc_authz` ved ugyldig state og får ingen spec-feil-redirect | Klienten ender på `/login` i stedet for `redirect_uri?error=` (008 F9 S3) | — |
| Limit per IP på `POST /magic-login` | Også e-postflom via aliaser (`x+1@`) mot én innboks. Kvoten per e-post stopper dem ikke. Krever en IP-modell (ADN 9 pkt 7, 009 F3) | ADN 11 |
| vinkjeller og univers-authgate kaller ikke kauth `/logout` | Refresh-familien revokeres ikke ved utlogging der. spekto bør bekreftes (009 P-betingelser) | ROADMAP H6 |
| Audit i samme transaksjon som admin-endringen | I dag logges `LogSync` etter at endringen er lagret. Feiler audit, står endringen og listen viser advarsel. Gjøres ved behov (009 F7) | ADN 11 |
| PB2 fail-open som beredskap | Magic-bekreftelse og admin-POST avvises når både `Sec-Fetch-Site` og gyldig `Origin` mangler. Viser P7 (iPhone-Mail, Gmail-appen) eller drift problemer, kan sjekken snus til fail-open uten DB-endring (009 PB2) | ADN 11 |
| vinkjeller: krev `aud` (streng eller array) og `token_use` | Kauth setter `aud=vinkjeller` fra 010. Tidligst én access-TTL og én refresh-syklus etter deploy av 010 | ADN 12 |
| pov (spekto, spekto-dev): krev `aud` (streng eller array) og `token_use` | Som over. Godta begge tjeneste-ID-ene | ADN 12 |
| klarsyn-web: krev `aud` (streng eller array) og `token_use` | Som over. analyse.klarsyn.net logger inn som `klarsyn`, så `aud=klarsyn` dekker begge | ADN 12 |
| univers/authgate: krev `aud` (streng eller array) og `token_use` | Som over, `aud=univers` | ADN 12 |
| wspekto: krev `aud` (streng eller array) og `token_use` | Repoet avklares først. Som over, `aud=wspekto` | ADN 12 |
| Engangs-handoff i stedet for access-token i `/dispatch?token=` | Tokenet ligger i URL-en (historikk, Referer, logger). Ferskhetskravet på nivå 0 begrenser skaden, men fjerner den ikke (010) | ADN 12 |
| `auth_time`-claim som ferskhetsgrunnlag på `/dispatch` nivå 0 | Settes bare ved interaktiv innlogging og arves ved refresh. Uten den kan et lekket refresh-token gå via refresh til nivå 0 og lage en ny familie med ny absolutt levetid (010 F3, security M1) | ADN 12 |
| Introspection eller `jti`-denylist | Access-tokens kan ikke trekkes tilbake hos klientene før de utløper. `jti` finnes fra 010 (ADN 12 pkt 4) | ADN 12 |
| Kortere access-TTL for univers (12 t) og refresh i authgate | Største eksponering for lekkede access-tokens, uavhengig av `aud` (ADN 12) | ROADMAP H5 |
| Håndhev `aud` på `/dispatch` nivå 1–5 | Når `dispatch_aud_mismatch` er ren i auditen. Nå bare logget (010 F3) | ADN 12 |
| `fetchmeta.SameOrigin` på `POST /do-login` og `POST /magic-login` | Login-CSRF: en fremmed side kan logge offeret inn på en konto angriperen kontrollerer. Fantes fra før, men gjelder nå alle auth-hoster. Passord er av i prod (010 F2, security M1) | ADN 11 |
| Avvis eller logg på `/token` når familiens `auth_host` ≠ `r.Host` | Passord på fremmed host med undertjeneste setter `refresh_token`-cookie på den hosten (010 F2, security M2) | — |
| `DoLogin` 403/401 avslører om passord er på per tjeneste | Tjeneste-ID-er er ikke hemmelige, så lav alvorlighet. Tas sammen med B4 (010 F2, security S1) | ROADMAP B4 |
| Den ubrukte `analyse`-raden i `services` | analyse.klarsyn.net logger inn som `klarsyn`, så raden brukes ikke. Fjern eller dokumenter (010) | ADN 12 |
| Kvote-DoS på magic link | 3 bestillinger per 15 min blokkerer offerets magic link. Akseptert risiko, som før 009 (009 F3 S3s) | ADN 11 |
| vinkjeller: godta `sub` som UUID, match eksisterende brukere på `email` første gang | Kontrakten for `sub_format=id`. Når klienten er klar, bytter kauth `sub_format` for tjenesten. Ingenting skjer før | ADN 13 |
| pov (spekto, spekto-dev): godta `sub` som UUID, match på `email` første gang | Som over. Begge tjeneste-ID-ene | ADN 13 |
| klarsyn-web: godta `sub` som UUID, match på `email` første gang | Som over. analyse.klarsyn.net logger inn som `klarsyn` | ADN 13 |
| univers/authgate: godta `sub` som UUID, match på `email` første gang | Som over | ADN 13 |
| wspekto: godta `sub` som UUID, match på `email` første gang | Repoet avklares først. Som over | ADN 13 |
| Eksplisitt kobling av en ny leverandørkonto etter fersk innlogging med en eksisterende identitet | **Admin-styrt invitasjon finnes for generiske leverandører (016).** Selvbetjent kobling for Google og Microsoft er **utsatt til første tjeneste med `auto_link=0` / Fase 5** (012-analysen). Uten den avvises en bruker med `auto_link=0` som bytter konto (`account_not_linked`). Til da kobler admin fra den gamle identiteten (012), og neste konto kobles som første | ROADMAP Fase 2/5, ADN 13, ADN 14 |
| Selvbetjening: kontoside der brukeren selv ser, kobler og kobler fra identiteter | **Utsatt til første tjeneste med `auto_link=0` / Fase 5.** kauth har ingen brukerrettet kontoside. 012 gjør dette admin-styrt | ROADMAP Fase 5, ADN 14 |
| Varsel til gammel adresse ved e-postendring i admin | Admin går god for ny adresse (012 PB1). Et varsel, ikke en bekreftelse, ville gjort en kontoovertakelse via admin synlig for brukeren. Krever e-posttjenesten i admin og treffes av Brevo-allowlisten | ADN 14 |
| Knapp for en annen `konge` til å åpne admin-bindingen (`admin_bound_at`) | 012 bruker en driftsprosedyre (`sqlite3`). Kommer hvis prosedyren brukes mer enn sjelden (012 D3d) | ADN 14 |
| Stram inn overgangsunntaket for `auto_link=0` | **Utsatt til første tjeneste med `auto_link=0` / Fase 5** (012-analysen). I dag kobles brukerens første identitet på e-post. Vurder f.eks. fersk magic link som krav. Merk at frakobling av alle identitetene (012) åpner unntaket igjen for brukeren | ADN 13, ADN 14 |
| Admin-vinduet: `konge`-brukere som ikke har logget inn i admin med Google etter deploy | Godkjenn (én innlogging) eller fjern `konge`. Til da kan en kobling via en tjeneste med `auto_link=1` bli første admin-identitet (011 F3, PD8b). 012 endrer ikke dette (PB2), men etter første godkjenning lukkes vinduet for godt (`admin_bound_at`) | ADN 13, ADN 14 |
| ~~`RevokeUserRefreshTokens`: fjern `OR email`~~ | Tas i 012 (K13). 0 rader uten `user_id` i prod 2026-10-15, ingen backfill | ADN 14 |
| `user_id`-FK uten `ON DELETE`, og trigger mot `UPDATE` av `public_id` | **Utsatt til GDPR-sletting** (ikke 012). Avgjøres når sletting av brukere kommer (011 F1) | ADN 13 |
| `err.Error()` i admin-feilmeldinger ved opprettelse og lagring av tjeneste (`services.go`) | Fantes fra før. Internfeil kan lekke til admin-siden (011 F4, security) | ROADMAP M7 |
| Flytt `identityViews` og `shortSubject` fra `users.go` til `users_identity.go` | Hører sammen med frakoblingen. Utsatt for å holde diffen i 012 liten (012 PD13 (1)) | ADN 14 |
| Trekk ut `dispatchOIDC` fra `/dispatch` | Nivå 0-sjekkene vokser (epoken i 012). Uttrekket gjøres separat, med egne tester (012 PD13 (2)). Brukersjekken på nivå 0 og `forwardRejectReason` på nivå 1–5 (013) bør da deles der det går | ADN 14, ADN 15 |
| Håndhev ferskhet på `/dispatch` nivå 1–5 | Fra 013 logges tokens eldre enn 120 s som `dispatch_token_stale … mode=audit` uten avvisning. Håndhev når auditen har vært ren i minst en uke i prod. Treff betyr at en klient kaller `/dispatch` med et lagret token, og det må avklares først (013, product-owner betingelse 1) | ADN 15 |
| Felles sjekk av unik-brudd | `isUniqueViolation` i `internal/auth/uniqueviolation.go`, og samme sjekk (kode 2067/1555) inline i `internal/admin/users.go` og `internal/admin/users_email.go`. Samles i én hjelper (012 F3) | ADN 14 |
| `token.ValidEmail` er romslig | Godtar `<`, `>` og andre tegn en adresse ikke kan ha, for alle metoder. Escapes overalt der den vises, og GitHub verifiserer ikke slike adresser, men en strengere syntakssjekk ville gitt forsvar i dybden (019 eval, T3 og T6.15) | ADN 21 |
