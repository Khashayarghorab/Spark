# Spark Control

A shared research GPU workstation has several front doors. Someone can start a notebook in JupyterHub, run a job over SSH, or work in a remote desktop. Spark Control gives researchers a common view of the machine and lets administrators manage access and resources across those sessions.

![Spark Control overview with workstation health, active sessions, and CPU, memory, and GPU history](docs/dashboard.png)

*The actual dashboard rendered with fictional researchers and sample measurements.*

## Workstation hardware

Spark Control runs on the NVIDIA DGX Spark shown here. Select a photo for the full-size view.

| DGX Spark in its stand | Workstation | Stand |
| --- | --- | --- |
| [![Front view of the DGX Spark fitted into the black stand](docs/dgx-spark-in-stand.jpg)](docs/dgx-spark-in-stand.jpg) | [![DGX Spark on the desk with the chassis and front grille visible](docs/dgx-spark.jpg)](docs/dgx-spark.jpg) | [![Empty black stand showing its open frame](docs/workstation-stand.jpg)](docs/workstation-stand.jpg) |

## Source code

- [Python service](spark-status/spark_status.py) — collects metrics, serves the API, records usage, and coordinates administrative actions.
- [Dashboard](spark-status/status.html) — the HTML, CSS, and JavaScript for the overview, charts, session views, and administration screens.
- [Installation script](spark-status/install.sh) and [systemd unit](spark-status/spark-status.service) — install and supervise the service on the Linux workstation.
- [JupyterHub migration](spark-status/spark-upgrade.sh) and [account management upgrade](spark-status/spark-upgrade-v4.sh) — deployment-specific migration scripts with rollback steps.

The source uses example account names and hostnames. The scripts assume an existing Linux workstation with JupyterHub, Guacamole, systemd, and Cloudflare Access. Adapt the accounts, protected users, service paths, hostnames, and access settings for your environment before running them.

**Explore the dashboard** · Download [the single-file demo](demo.html) and open it in a browser. It illustrates the resource view with fictional sessions and usage figures. It works offline.

## What the project does

- Collects service health, GPU activity, disk use, and per-researcher resource history through a Python standard-library service.
- Coordinates onboarding across Linux accounts, JupyterHub, Apache Guacamole remote desktops, and Cloudflare Access. Administrators can follow each provisioning step and review recorded actions.
- Applies CPU and memory limits per Linux user and displays GPU-share warnings. Historical usage helps the team discuss how to share the workstation.

## How it fits together

```mermaid
flowchart LR
    Browser --> Access[Cloudflare Access and tunnel]
    Access -->|Unix socket| Control[Spark Control]
    Control --> Metrics[Linux and GPU telemetry]
    Control --> History[Usage history and action log]
    Control --> Accounts[Linux accounts and systemd slices]
    Control --> Hub[JupyterHub]
    Control --> Desktop[Guacamole]
    Control --> Policies[Access policies]
```

## One resource budget per researcher

A memory cap on a notebook server alone leaves desktop and shell workloads outside that budget. Spark Control uses JupyterHub's SystemdSpawner to place the notebook service in the researcher's systemd user slice alongside their other sessions. Setting `MemoryMax` and `CPUQuota` on that slice applies a shared budget across those entry points. GPU share is advisory on this workstation.

## Validation

The deployment handover records an end-to-end test with a disposable account. All seven onboarding steps and all six removal steps passed. The browser demo uses a fixed snapshot and models only the monitoring view.
