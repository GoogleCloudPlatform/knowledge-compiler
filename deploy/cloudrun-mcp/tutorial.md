# Deploy Knowledge Compiler MCP Server on Google Cloud

<walkthrough-tutorial-duration duration="5"></walkthrough-tutorial-duration>

Deploy a self-hosted, tenant-isolated **Model Context Protocol (MCP)** server backed by **Cloud Run** and **versioned Cloud Storage (GCS) Managed Folders** inside your own Google Cloud project.

## 1. Select Your Google Cloud Project

Choose the Google Cloud project where your isolated OKF knowledge vaults and Cloud Run MCP server will run.

<walkthrough-project-setup billing="true"></walkthrough-project-setup>

Set your project and preferred region (defaults to `northamerica-northeast1` — Montreal):

```bash
export PROJECT_ID="<walkthrough-project-id/>"
export REGION="northamerica-northeast1"
export SERVICE_NAME="knowledge-compiler-mcp"
export IMAGE_URI="${REGION}-docker.pkg.dev/${PROJECT_ID}/${SERVICE_NAME}/server:latest"
gcloud config set project "${PROJECT_ID}"
```

## 2. Enable APIs & Bootstrap Artifact Registry (Terraform)

Enable required APIs, grant minimal Cloud Build roles on fresh projects where `iam.automaticIamGrantsForDefaultServiceAccounts` is enforced, and let Terraform create the Artifact Registry repository before the first container build (preventing `409 Already Exists` collisions):

```bash
gcloud services enable \
  run.googleapis.com \
  storage.googleapis.com \
  artifactregistry.googleapis.com \
  cloudbuild.googleapis.com \
  iam.googleapis.com

PROJECT_NUM="$(gcloud projects describe "${PROJECT_ID}" --format='value(projectNumber)')"
COMPUTE_SA="${PROJECT_NUM}-compute@developer.gserviceaccount.com"
for ROLE in roles/cloudbuild.builds.builder roles/storage.objectViewer roles/artifactregistry.writer roles/logging.logWriter; do
  gcloud projects add-iam-policy-binding "${PROJECT_ID}" \
    --member="serviceAccount:${COMPUTE_SA}" \
    --role="${ROLE}" \
    --condition=None \
    --quiet > /dev/null
done

cd deploy/cloudrun-mcp/terraform
terraform init
terraform apply -auto-approve \
  -target=google_artifact_registry_repository.mcp_images \
  -var="project_id=${PROJECT_ID}" \
  -var="region=${REGION}" \
  -var="service_name=${SERVICE_NAME}" \
  -var="container_image=${IMAGE_URI}"
cd ../../..
```

## 3. Build the Container Image

Build and push the container image from the repository root in your chosen region using Cloud Build:

```bash
gcloud builds submit \
  --region="${REGION}" \
  --config deploy/cloudrun-mcp/cloudbuild.yaml \
  --substitutions="_IMAGE_URI=${IMAGE_URI}" \
  .
```

## 4. Deploy With Terraform

Apply the full Terraform module. By default this deploys in **`iam_single_tenant`** mode (Cloud Run IAM enforced, public access blocked, GCS Object Versioning + Uniform Bucket-Level Access enabled):

```bash
cd deploy/cloudrun-mcp/terraform
terraform apply \
  -var="project_id=${PROJECT_ID}" \
  -var="region=${REGION}" \
  -var="service_name=${SERVICE_NAME}" \
  -var="container_image=${IMAGE_URI}" \
  -var="auth_mode=iam_single_tenant" \
  -var="single_tenant_id=default-tenant"
```

> **Multi-tenant OIDC JWT or Google OAuth 2.0 mode:**
> - For **Google OAuth 2.0** access-token clients (validating `Authorization: Bearer ya29...` via `oauth2.googleapis.com/tokeninfo` and scoping each verified email domain to `tenants/<domain-slug>/`): pass `-var="auth_mode=google_oauth"`, `-var="allow_unauthenticated_invoker=true"` (sets Cloud Run `invoker_iam_disabled = true`, no `allUsers` IAM binding needed), `-var='allowed_tenants=["example-com"]'`, `-var='initial_tenants=["example-com"]'`, and optionally `-var='oauth_client_ids=["<client-id>.apps.googleusercontent.com"]'` to pin accepted OAuth clients.
> - For **OIDC JWT** providers (Microsoft Entra ID, Okta, Auth0, Google OIDC): pass `-var="auth_mode=oauth_jwt"`, `-var="allow_unauthenticated_invoker=true"`, `-var="oidc_issuer=..."`, `-var="oidc_audience=..."`, `-var="tenant_claim=tenant_id"`, and `-var='initial_tenants=["acme","globex"]'`.

## 5. Seed the OKF v0.3 Starter Vault

Upload the included clean-room starter vault (`examples/starter-vault/`) into your isolated GCS Managed Folder (`default-tenant` for `iam_single_tenant`, or `<domain-slug>` such as `example-com` for `google_oauth`):

```bash
BUCKET="$(terraform output -raw vault_bucket_name)"
TENANT_SLUG="default-tenant"  # Use your verified domain slug (e.g. example-com) in google_oauth mode
gcloud storage cp -r ../../../examples/starter-vault/* "gs://${BUCKET}/tenants/${TENANT_SLUG}/"
```

## 6. Verify Live MCP Calls

Grab the deployed MCP URL and test a BM25 `kc_query_vault` call using your Cloud Run identity token (`iam_single_tenant`) or OAuth 2.0 access token (`google_oauth`):

```bash
MCP_URL="$(terraform output -raw mcp_endpoint_url)"
BEARER_TOKEN="$(gcloud auth print-identity-token)"  # Or: gcloud auth print-access-token (when testing google_oauth without oauth_client_ids pinning)

curl -sS -X POST "${MCP_URL}" \
  -H "Authorization: Bearer ${BEARER_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kc_query_vault","arguments":{"query":"BigQuery partition pruning","limit":3}}}' \
  | python3 -m json.tool
```

Print the ready-to-paste client configuration:

```bash
terraform output -raw mcp_client_config_snippet
```

> **Interactive MCP Apps (`text/html;profile=mcp-app`):** In MCP Apps-compatible hosts, asking the assistant to summarize your knowledge graph invokes `kc_get_graph_summary` (bound to `ui://knowledge-compiler/graph-explorer`) and renders the interactive 60 FPS 2D/3D WebGL Knowledge Graph inline with host light/dark theming, lazy `kc_read_note` node inspection, and **"Ask in Chat"** follow-ups.

## 7. Optional: Enable Write, Capture & Headless Async Compiler Worker

By default, the deployment is read-only (`allow_writes = false`, `enable_compiler_worker = false`) and keeps the server image slim with zero LLM SDKs. To opt in to `kc_write_note`, create-only `kc_capture_raw`, and the `purpose.md`-driven `google-genai` Cloud Run Job (`kc_start_compile` / `kc_get_compile_status`):

```bash
export WORKER_IMAGE_URI="${REGION}-docker.pkg.dev/${PROJECT_ID}/${SERVICE_NAME}/worker:latest"
gcloud builds submit \
  --region="${REGION}" \
  --config deploy/cloudrun-mcp/cloudbuild.worker.yaml \
  --substitutions="_IMAGE_URI=${WORKER_IMAGE_URI}" \
  .

cd deploy/cloudrun-mcp/terraform
terraform apply \
  -var="project_id=${PROJECT_ID}" \
  -var="region=${REGION}" \
  -var="service_name=${SERVICE_NAME}" \
  -var="container_image=${IMAGE_URI}" \
  -var="allow_writes=true" \
  -var="enable_compiler_worker=true" \
  -var="worker_container_image=${WORKER_IMAGE_URI}"
```

## Done!

<walkthrough-conclusion-trophy></walkthrough-conclusion-trophy>

Your tenant-isolated Knowledge Compiler MCP Server is live inside your Google Cloud project.
