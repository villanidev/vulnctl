# vulnctl

CLI nativo (Quarkus 4 + picocli + GraalVM/Mandrel) que roda numa pipeline agendada do GitLab
(2x/dia): busca vulnerabilidades **Critical/High** no Sysdig, resolve o owner de cada imagem
via OpsLevel, cria tickets no Jira (um por CVE, transicionados para pré-triagem) e notifica
no Microsoft Teams com os links. O estado vive num SQLite versionado no Generic Package
Registry do GitLab.

```
pull-db → fetch → opslevel → tickets → notify → push-db
   │         │         │          │         │        │
 GitLab    Sysdig   OpsLevel    Jira     Teams    GitLab
 Registry   API      GraphQL    REST API  Webhook  Registry
```

## Comandos (7)

| Comando | Papel | Integração |
|---|---|---|
| `vulnctl pull-db` | Baixa o DB mais recente do registry (no-op na primeira execução) | GitLab Generic Package Registry |
| `vulnctl fetch` | Busca Critical/High (filtro server-side, paginação por cursor, 1 virtual thread por severidade) e grava itens novos | Sysdig |
| `vulnctl opslevel` | Resolve owner por imagem (alias derivado do nome da imagem) e grava no SQLite | OpsLevel (GraphQL) |
| `vulnctl tickets` | Agrupa por CVE, cria **ou reaproveita** o ticket no Jira, transiciona para pré-triagem, resolve assignee | Jira Cloud REST v3 |
| `vulnctl notify` | Notifica itens pendentes com links dos tickets e marca como notificados | Microsoft Teams |
| `vulnctl push-db` | Envia o DB ao registry (versão default: `CI_PIPELINE_ID`) | GitLab Generic Package Registry |
| `vulnctl run` | Orquestra fetch → opslevel → tickets → notify numa única JVM (local/CI manual) | todas exceto registry |

Opções comuns a todos os comandos: `--dry-run`, `--verbose`. Cada comando tem opções próprias
(`--severities`, `--page-limit`, `--alias-mode`, `--max-groups`, `--version`, `--skip`).
Run `vulnctl <comando> --help` para detalhes.

## Máquina de estados e idempotência

```
NEW ──(opslevel: owner)── NEW* ──(tickets: create+transition)── PRE_TRIAGE ──(notify)── NOTIFIED
                          (*owner opcional; sem owner → label needs-owner)
```

- **Dedup de findings**: fingerprint SHA-256 de `image|cve|package|version|severity` com
  `PRIMARY KEY` — severidade que muda gera novo item por design.
- **Dedup de tickets**: JQL por label `vulnfp-<sha256 do CVE>`; o Jira é a fonte de verdade,
  o SQLite é cache. Crash entre `create` e `transition` → re-execução encontra o ticket,
  consulta o status (chamada extra apenas nesse ramo) e transiciona se necessário.
- **Caminho feliz do Jira: exatamente 2 chamadas** (`POST /issue` + `POST /transitions`, com
  o id da transição vindo de `JIRA_TRANSITION_PRE_TRIAGE_ID`).
- **Notificação**: só depois de `2xx` do Teams os itens viram `NOTIFIED` (at-least-once).

## Pipeline GitLab (`.gitlab-ci.yml`)

1. `pull-db` baixa o DB (artefato carrega o arquivo entre estágios);
2. `fetch` → `opslevel` (com `allow_failure: true` — OpsLevel fora do ar não bloqueia;
   os tickets nascem com label `needs-owner`) → `tickets` → `notify`;
3. `push-db` roda com `when: always` (envia o DB mesmo se o `notify` falhar).

Agende em **Build → Pipeline schedules** com interval `0 */12 * * *`.

## Build da imagem nativa

```bash
./mvnw package -Dnative -Dquarkus.native.container-build=true -DskipTests
docker build -f Dockerfile.native -t ${CI_REGISTRY_IMAGE}/vulnctl:latest .
docker push ${CI_REGISTRY_IMAGE}/vulnctl:latest
```

## Variáveis de ambiente

| Variável | Uso |
|---|---|
| `DB_PATH` | Caminho do SQLite (default `findings.db`) |
| `SYSDIG_BASE_URL`, `SYSDIG_TOKEN` | API do Sysdig (ex.: `https://us2.app.sysdig.com`) |
| `SYSDIG_SEVERITIES` | Filtro server-side (default `critical,high`) |
| `JIRA_BASE_URL`, `JIRA_EMAIL`, `JIRA_API_TOKEN` | Jira Cloud (API token de id.atlassian.com) |
| `JIRA_PROJECT_KEY`, `JIRA_PROJECT_ID`, `JIRA_ISSUE_TYPE_ID` | Projeto/issue type |
| `JIRA_TRANSITION_PRE_TRIAGE_ID` | Id da transição para pré-triagem (env, nunca hardcode) |
| `JIRA_PRE_TRIAGE_STATUS_NAME` | Nome do status alvo (default `Pré-triagem`) |
| `OPSLEVEL_BASE_URL`, `OPSLEVEL_TOKEN`, `OPSLEVEL_ALIAS_MODE` | OpsLevel (`path` ou `name`) |
| `TEAMS_WEBHOOK_URL` | Webhook do Teams (O365 connector ou Power Automate) |
| `CI_API_V4_URL`, `CI_PROJECT_ID`, `GITLAB_PACKAGE_TOKEN` | Registry do GitLab |
| `GITLAB_DB_PACKAGE`, `GITLAB_DB_FILE`, `CI_PIPELINE_ID` | Nome do pacote/arquivo/versão |

Cadastre os tokens como **CI/CD variables** mascaradas (`masked: true`), preferencialmente
`protected: true`. Recomenda-se usuário de serviço no Jira (`svc-sysdig-bot`) com acesso
apenas ao projeto de segurança.

## Desenvolvimento local

```bash
# fetch isolado
DB_PATH=./local.db ./mvnw quarkus:run -Dquarkus.args="fetch --dry-run"

# ciclo completo sem registry
DB_PATH=./local.db ./mvnw quarkus:run -Dquarkus.args="run"

# testes
./mvnw test
```

## Pontos a validar na primeira integração

1. **`quarkiverse.jdbc.version`** no `pom.xml` — versão do `io.quarkiverse.jdbc:quarkus-jdbc-sqlite`
   compatível com o stream Quarkus 4.0 (ajustar a propriedade se necessário).
2. **Campos da resposta do Sysdig** (`SysdigClient.SysdigFinding`) — ajuste os `@JsonProperty`
   conforme a API da sua região.
3. **Id da transição** de pré-triagem no workflow do projeto de segurança, e campos
   obrigatórios na tela dessa transição (validators podem rejeitar o payload do bot).
4. **Alias de serviço no OpsLevel** — convenção `path` (sem host do registry) ou `name`;
   imagens sem serviço correspondente ganham label `needs-owner`.
5. **Webhook do Teams** — O365 Connectors estão sendo descontinuados; se o tenant usa
   Power Automate, o payload (Adaptive Card em `attachments`) é ajustado em `TeamsService`.
