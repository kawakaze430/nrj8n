# rjn8n-sandbox-service

[![CI](https://github.com/kawakaze430/rjn8n-sandbox-service/actions/workflows/ci.yml/badge.svg)](https://github.com/kawakaze430/rjn8n-sandbox-service/actions/workflows/ci.yml)

Isolated, on-demand execution environments behind a REST API. Each sandbox is a container (Docker/Sysbox runner) or a Firecracker microVM, with a small HTTP daemon inside that runs commands and handles files. Runners register with a central API, which places sandboxes and proxies requests to them.

## Get started

| I want to… | Read |
| --- | --- |
| Run it on a Linux host with Sysbox | [docs/quickstart-linux.md](docs/quickstart-linux.md) |
| Run the Firecracker runner on a KVM host | [docs/quickstart-firecracker-linux.md](docs/quickstart-firecracker-linux.md) |
| Develop on macOS | [docs/quickstart-macos.md](docs/quickstart-macos.md) |
| Deploy to Kubernetes | [docs/quickstart-k8s.md](docs/quickstart-k8s.md) |
| Call the API | [docs/API.md](docs/API.md) · [TypeScript SDK](sdk/README.md) |
| Build and test | [docs/development.md](docs/development.md) |

The full index, including architecture, security model, configuration, operations and release process, is in [docs/README.md](docs/README.md).

## Local source build

Clone `https://github.com/kawakaze430/rjn8n-sandbox-service.git` and run `bash scripts/run-locally.sh`. This builds the API, runner, and sandbox images locally and bootstraps mutual TLS. Linux uses Sysbox. macOS uses the Docker Desktop overlay.

For direct Compose commands after that build, set `ARCH=amd64` or `ARCH=arm64`. Set `SANDBOX_LOCAL_PLATFORM=macos` on macOS. Run `docker compose -f docker-compose.local.yml up --build` to start the API and runners.

The release and published-image examples in the upstream deployment guides use upstream artifacts.

## License

Source under the [Sustainable Use License](LICENSE.md). Files and directories with `.ee` in the name are under the [n8n Enterprise License](LICENSE_EE.md).
