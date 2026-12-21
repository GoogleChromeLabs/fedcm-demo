*This is not an officially supported Google product. This project is not
eligible for the [Google Open Source Software Vulnerability Rewards
Program](https://bughunters.google.com/open-source-security). This project is intended for demonstration purposes only. It is not
intended for use in a production environment.*

# Federated Credential Management (FedCM) Demos

This directory contains a collection of demos for the [Federated Credential Management (FedCM) API](https://developer.chrome.com/docs/identity/fedcm/overview). These demos illustrate how a browser can mediate identity federation between a website (Relying Party) and an identity provider.

The typical flow involves two main parties: a Relying Party (RP) and an Identity Provider (IdP).

## Projects

This directory contains the following demo projects:

*   **`fedcm-demo-rp/`**: A demo **Relying Party (RP)**. An RP is a website that a user wants to sign in to. Instead of managing its own user accounts and passwords, it relies on a trusted third party (an Identity Provider) to handle user authentication. This demo shows how an RP integrates with the FedCM API to request user credentials.

*   **`fedcm-demo-idp/`**: A demo **Identity Provider (IdP)**. An IdP is a service that manages user identities and provides authentication. When an RP requests to sign in a user, the IdP is responsible for authenticating the user (e.g., via username/password) and issuing an identity token back to the RP, via the browser's FedCM API.

*   **`fedcm-demo-idp-2/`**: A second demo **Identity Provider (IdP)**. This IdP is functionally similar to `fedcm-demo-idp`. Its primary purpose is to be run alongside the first IdP to demonstrate how FedCM supports a multi-IdP account chooser, allowing users to select from different identity providers within a single sign-in flow.

## Running the Demos

This project is configured to run the three main demos (`fedcm-demo-rp`, `fedcm-demo-idp`, and `fedcm-demo-idp-2`) concurrently with a single command. This setup uses **Caddy** as a reverse proxy to accurately simulate a real-world, cross-site environment with HTTPS.

### Prerequisites

1.  **Node.js and npm**: Ensure you have Node.js (v22.12+ / v24 LTS) and npm installed.
2.  **Available Ports**: The demo servers require ports `8080`, `8081`, and `8082` to be free. You can check for running processes on these ports with the following commands:
       
        lsof -i :8080 -i :8081 -i :8082

    If any of these commands show output, you will need to stop the process using that port before proceeding.


### 1. Configure Environment Variables

Each demo project needs to know the URLs and local ports of the other projects. Create a `.env` file in the repository root with the following contents:

```
IDP1_URL=https://fedcm-demo-idp.localhost:8443
IDP2_URL=https://fedcm-demo-idp-2.localhost:8443
RP_URL=https://fedcm-demo-rp.localhost:8443
PROVIDER_URLS=["https://fedcm-demo-idp.localhost:8443", "https://fedcm-demo-idp-2.localhost:8443"]
IDP1_PORT=8081
IDP2_PORT=8082
CODE_SOURCE=https://github.com/GoogleChromeLabs/fedcm-demo
```

### 2. Install, Build, and Run the Environment

From the repository root, run:

```bash
# Install root dependencies and dependencies for all sub-projects
npm install

# Build frontend assets (dist/) for all three demo projects
npm run build

# Start all demo projects and the Caddy proxy
npm start
```

> **Note:** On first run, Caddy creates a local root CA to serve HTTPS on `:8443`. To avoid browser certificate warnings, run `sudo ./node_modules/.bin/caddy trust` once in a second terminal while `npm start` is running so Caddy installs its local root CA into your system trust store.

#### What `npm start` Does

The `npm start` command triggers the entire environment setup:

1.  **Starts Demo Servers**: It starts the servers for the three core projects:
    *   `fedcm-demo-rp` on port `8080`
    *   `fedcm-demo-idp` on port `8081`
    *   `fedcm-demo-idp-2` on port `8082`

    Their logs will appear in your terminal with color-coded prefixes like `[RP]`, `[IDP]`, and `[IDP-2]`.

2.  **Waits for Servers**: It waits until all three demo servers are up and running before proceeding.

3.  **Starts Caddy Proxy**: Once the servers are ready, it launches the Caddy reverse proxy. The proxy provides the secure HTTPS layer and maps the running demo servers to the `.local` domains you configured in your hosts file:
    *   `https://fedcm-demo-rp.localhost:8443` → `localhost:8080`
    *   `https://fedcm-demo-idp.localhost:8443` → `localhost:8081`
    *   `https://fedcm-demo-idp-2.localhost:8443` → `localhost:8082`

    The first time it runs, it may ask for your system password to install the certificates. Caddy's logs are saved to a `caddy.log` file in this directory.

### Access the locally running Demos 

With the environment running, you can now test the FedCM flow:
   *   [https://fedcm-demo-rp.localhost:8443](https://fedcm-demo-rp.localhost:8443) - Relying Party (RP)
   *   [https://fedcm-demo-idp.localhost:8443](https://fedcm-demo-idp.localhost:8443) - Identity Provider (IdP)
   *   [https://fedcm-demo-idp-2.localhost:8443](https://fedcm-demo-idp-2.localhost:8443) - Another Identity Provider (IdP)

## Try out the deployed demos 

With the environment running, you can now test the FedCM flow:
   * [https://fedcm-demo-rp.dev](https://fedcm-demo-rp.dev)
   * [https://fedcm-demo-idp.dev](https://fedcm-demo-idp.dev)
   * [https://fedcm-demo-idp-2.dev](https://fedcm-demo-idp-2.dev)


## FedCM Feature Demos

This project demonstrates various features of the **Federated Credential Management (FedCM) API**. 

| Feature | Demo Page | Documentation |
| :--- | :--- | :--- |
| **Passive Mode**  | [`https://fedcm-demo-rp.localhost:8443/`](https://fedcm-demo-rp.localhost:8443/) | [FedCM Auto-reauthentication](https://developer.chrome.com/docs/identity/fedcm/implement/relying-party#auto-reauthn) |
| **Active Mode** | [`https://fedcm-demo-rp.localhost:8443/active-mode`](https://developer.chrome.com/docs/identity/fedcm/overview#fedcm_ui_modes) | [FedCM Sign-in Flow](https://developer.chrome.com/docs/identity/fedcm/overview#fedcm_ui_modes) |
| **Multiple IdPs** | [`https://fedcm-demo-rp.localhost:8443/multi-idp`](https://fedcm-demo-rp.localhost:8443/multi-idp) | [FedCM Developer Guide](https://developer.chrome.com/docs/identity/fedcm/implement/identity-provider) |
| **Domain Hint**  | [`https://fedcm-demo-rp.localhost:8443/domain-hint`](https://fedcm-demo-rp.localhost:8443/domain-hint) | [Using `domain_hint`](https://developer.chrome.com/docs/identity/fedcm/implement/relying-party#domain-hint) |
| **Domain Hint in Passive Mode** | [`https://fedcm-demo-rp.localhost:8443/domain-hint-passive`](https://fedcm-demo-rp.localhost:8443/domain-hint-passive) | [Using `domain_hint`](https://developer.chrome.com/docs/identity/fedcm/implement/relying-party#domain-hint) |
| **Custom Fields**  | [`https://fedcm-demo-rp.localhost:8443/alternative-fields`](https://fedcm-demo-rp.localhost:8443/alternative-fields) | [IdP Sign-in Endpoint](https://developer.chrome.com/docs/identity/fedcm/implement/relying-party#fields) |
| **FedCM in iframe**  | [`https://fedcm-demo-rp.localhost:8443/iframe`](https://fedcm-demo-rp.localhost:8443/iframe) | [Call FedCM from cross-origin iframe](https://developer.chrome.com/docs/identity/fedcm/implement/relying-party#call_fedcm_from_within_a_cross-origin_iframe) |
| **JSON response in ID assertion endpoint**  | [`https://fedcm-demo-rp.dev/json-response`](https://fedcm-demo-rp.dev/json-response) | [ID assertion endpoint](https://developer.chrome.com/docs/identity/fedcm/implement/identity-provider#id-assertion-endpoint) |