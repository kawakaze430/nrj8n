![Banner image](assets/readme-banner.jpg)

# nrj8n – Workflow Automation

[![CI](https://github.com/kawakaze430/nrj8n/actions/workflows/ci-master.yml/badge.svg)](https://github.com/kawakaze430/nrj8n/actions/workflows/ci-master.yml)

Fair-code platform to build and deploy AI agents and workflows. Combine a visual canvas with custom code, run it locally, and connect to 1500+ integrations. AI automation you can trust with real work, from prototype to production.

![n8n.io - Screenshot](assets/n8n-screenshot-readme.png)

## Key Capabilities

- **AI-Native Automation Platform**: Build and operationalize AI workflows and multi-step agents using your own data, models, and tools
- **Model Flexibility, No Lock-In**: Connect to OpenAI, Anthropic, Google, or open-source models and switch providers without changing your architecture
- **From Prototype to Production**: Design multi-step AI workflows with logic, tool use, human approvals, and full observability
- **Code When You Need It**: Combine visual building with JavaScript, Python, and npm packages for advanced AI workflows
- **Enterprise-Ready AI**: Self-host or deploy securely with role-based access, audit trails, and support for sensitive data
- **Leverage What Already Exists**: 1500+ integrations and 9,000+ workflow [templates](https://n8n.io/workflows) to connect AI with your existing systems

## Run from source with Docker

Use Node.js **26.13.1** and pnpm **12.4.2**. On Linux, install Git, Python 3, Make, a C++ compiler, and Docker with Buildx and Compose v2. On Windows, enable WSL 2 and Docker Desktop integration with your Linux distribution, then use its shell for the build. Compose 2.40.3 is the validation version.

```sh
git clone https://github.com/kawakaze430/nrj8n.git
cd nrj8n
cp .env.standalone.example .env
chmod 600 .env
```

Set `N8N_ENCRYPTION_KEY` in `.env` to a unique persistent secret. Generate one with `openssl rand -hex 32`. Keep the key with your backups, since the instance needs it to decrypt credentials. Then build the workspace and start Compose.

```sh
npm install --global pnpm@12.4.2
pnpm install --frozen-lockfile
pnpm build:n8n > build.log 2>&1
docker compose -f docker-compose.local.yml up --build
```

Open http://localhost:5678. The default stack uses SQLite and persists `/home/node/.n8n` in a named volume. The Compose file builds the application image from the repository Dockerfile and its `compiled/` output. It uses the base and builder image pins from `docker/docker-bake.hcl`.

### Optional services

- **PostgreSQL 18.4:** Set `DB_TYPE=postgresdb` and fill in `DB_POSTGRESDB_PASSWORD`. Start with `docker compose -f docker-compose.local.yml --profile postgres up --build`. The example includes the host, port, database, user, and schema settings. For an existing PostgreSQL instance, set its connection settings and omit the profile.
- **External task runners:** Set `N8N_RUNNERS_MODE=external`, `N8N_RUNNERS_BROKER_LISTEN_ADDRESS=0.0.0.0`, and a shared `N8N_RUNNERS_AUTH_TOKEN`. Start with `docker compose -f docker-compose.local.yml --profile runners up --build`. Docker builds the launcher with Go 1.27.4 from [the local source mirror](vendor/rjtask-runner-launcher). The runner image also includes the JavaScript and Python 3.13 runners.
- **Code sandbox:** Set `N8N_CODE_TASKS_BACKEND=sandbox` and fill in `N8N_CODE_SANDBOX_API_KEY`, `SANDBOX_RUNNER_REGISTRATION_TOKEN`, and `SANDBOX_RUNNER_API_KEY` with separate secrets. Start with `docker compose -f docker-compose.local.yml --profile sandbox up --build`. Compose builds the API, runner, and sandbox images from [the local source mirror](vendor/rjn8n-sandbox-service). This profile needs Docker access at `/var/run/docker.sock` and support for a privileged Docker-in-Docker sandbox runner. Use it on a dedicated local machine or VM. The API and runner ports stay on the Compose network. Follow [the sandbox source repository](https://github.com/kawakaze430/rjn8n-sandbox-service) for Sysbox and Firecracker setups.

The Compose file publishes the editor on host loopback. If you set another `N8N_PORT`, update `WEBHOOK_URL` to match. Set `N8N_HOST` and `WEBHOOK_URL` to the public hostname and URL when configuring a reverse proxy, and set `N8N_SECURE_COOKIE=true` when HTTPS is enabled.

### Standalone settings and dependencies

The sample disables diagnostics, version notices, templates, personalization, hiring and dynamic banners, external frontend hooks, and the hosted MCP registry. See [.env.standalone.example](.env.standalone.example) for the exact flags. Integrations still contact the services you configure.

The workspace resolves five JavaScript dependencies from local tarballs. See the [vendor manifest](vendor/MANIFEST.md) for source revisions, licenses, checksums, and build commands. Run `node scripts/verify-standalone.mjs` after installation. The root package is `nrj8n-monorepo`. The CLI executable is `n8n` for compatibility with workspace scripts.

Use the local Compose file to build and run from source. The `docker/get-n8n.sh` installer uses nrj8n images from GitHub Container Registry when those images are available.

## Resources

- 📚 [Documentation](https://docs.n8n.io)
- 🔧 [1500+ Integrations](https://n8n.io/integrations)
- 💡 [Example Workflows](https://n8n.io/workflows)
- 🤖 [AI & LangChain Guide](https://docs.n8n.io/advanced-ai/)
- 👥 [Community Forum](https://community.n8n.io)
- 📖 [Community Tutorials](https://community.n8n.io/c/tutorials/28)

## Support

Need help? Our community forum is the place to get support and connect with other users:
[community.n8n.io](https://community.n8n.io)

## License

nrj8n is [fair-code](https://faircode.io) distributed under the [Sustainable Use License](LICENSE.md) and [n8n Enterprise License](LICENSE_EE.md).

- **Source Available**: Always visible source code
- **Self-Hostable**: Deploy anywhere
- **Extensible**: Add your own nodes and functionality

[Enterprise Licenses](mailto:license@n8n.io) available for additional features and support.

Additional information about the license model can be found in the [docs](https://docs.n8n.io/n8n-community-license/).

## Contributing

Found a bug 🐛 or have a feature idea ✨? Check our [Contributing Guide](CONTRIBUTING.md) for a setup guide & best practices.
