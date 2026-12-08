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

## 2. Enable Required APIs & Create Artifact Registry

Enable Cloud Run, Cloud Storage, Artifact Registry, Cloud Build, and IAM APIs, then create the Docker repository for your image:

```bash
gcloud services enable \
  run.googleapis.com \
  storage.googleapis.com \
  artifactregistry.googleapis.com \
  cloudbuild.googleapis.com \
  iam.googleapis.com

gcloud artifacts repositories create "${SERVICE_NAME}" \
  --repository-format=docker \
  --location="${REGION}" \
  --description="Knowledge Compiler MCP Server images" || true
```

## 3. Build the Container Image

Build the container image from the repository root using Cloud Build:

```bash
gcloud builds submit \
  --config deploy/cloudrun-mcp/cloudbuild.yaml \
  --substitutions="_IMAGE_URI=${IMAGE_URI}" \
  .
```

## 4. Deploy With Terraform

Initialize and apply the Terraform module. By default this deploys in **`iam_single_tenant`** mode (Cloud Run IAM enforced, public access blocked, GCS Object Versioning + Uniform Bucket-Level Access enabled):

```bash
cd deploy/cloudrun-mcp/terraform
terraform init
terraform apply \
  -var="project_id=${PROJECT_ID}" \
  -var="region=${REGION}" \
  -var="service_name=${SERVICE_NAME}" \
  -var="container_image=${IMAGE_URI}" \
  -var="auth_mode=iam_single_tenant" \
  -var="single_tenant_id=default-tenant"
```

> **Multi-tenant OIDC JWT mode:** To serve multiple isolated clients from one Cloud Run endpoint using Google Workspace, Microsoft Entra ID, or Okta JWTs, pass `-var="auth_mode=oauth_jwt"`, `-var="oidc_issuer=..."`, `-var="oidc_audience=..."`, `-var="tenant_claim=tenant_id"`, and `-var='initial_tenants=["acme","globex"]'`.

## 5. Seed the OKF v0.3 Starter Vault

Upload the included clean-room starter vault (`examples/starter-vault/`) into the `default-tenant` isolated GCS Managed Folder:

```bash
BUCKET="$(terraform output -raw vault_bucket_name)"
gcloud storage cp -r ../../../examples/starter-vault/* "gs://${BUCKET}/tenants/default-tenant/"
```

## 6. Verify Live MCP Calls

Grab the deployed MCP URL and test `initialize`, `tools/list`, and a BM25 `kc_query_vault` call using your authenticated Cloud Run identity token:

```bash
MCP_URL="$(terraform output -raw mcp_endpoint_url)"
ID_TOKEN="$(gcloud auth print-identity-token)"

curl -sS -X POST "${MCP_URL}" \
  -H "Authorization: Bearer ${ID_TOKEN}" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"kc_query_vault","arguments":{"query":"BigQuery partition pruning","limit":3}}}' \
  | python3 -m json.tool
```

Print the ready-to-paste client configuration:

```bash
terraform output -raw mcp_client_config_snippet
```

## Done!

<walkthrough-conclusion-trophy></walkthrough-conclusion-trophy>

Your tenant-isolated Knowledge Compiler MCP Server is live inside your Google Cloud project.
