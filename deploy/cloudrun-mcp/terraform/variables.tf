# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

variable "project_id" {
  description = "Google Cloud project ID where the isolated MCP Server and GCS vault will be deployed."
  type        = string
}

variable "region" {
  description = "Google Cloud region for Cloud Run, Artifact Registry, and the versioned GCS vault bucket."
  type        = string
  default     = "northamerica-northeast1"
}

variable "service_name" {
  description = "Cloud Run service name for the Knowledge Compiler MCP Server."
  type        = string
  default     = "knowledge-compiler-mcp"
}

variable "bucket_name" {
  description = "Globally unique GCS bucket name for tenant-isolated OKF vaults. Defaults to '<project_id>-kc-mcp-vault'."
  type        = string
  default     = ""
}

variable "container_image" {
  description = "Container image URI built via deploy/cloudrun-mcp/cloudbuild.yaml."
  type        = string
}

variable "auth_mode" {
  description = "Authentication mode: 'iam_single_tenant' (Cloud Run IAM), 'oauth_jwt' (OIDC multi-tenant JWT), 'google_oauth' (Google OAuth 2.0 access token via tokeninfo), or 'iap' (Identity-Aware Proxy)."
  type        = string
  default     = "iam_single_tenant"

  validation {
    condition     = contains(["iam_single_tenant", "oauth_jwt", "google_oauth", "iap"], var.auth_mode)
    error_message = "auth_mode must be one of 'iam_single_tenant', 'oauth_jwt', 'google_oauth', or 'iap'."
  }
}

variable "single_tenant_id" {
  description = "Required when auth_mode == 'iam_single_tenant': single isolated tenant slug served by this Cloud Run instance."
  type        = string
  default     = "default-tenant"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9_-]{1,62}$", var.single_tenant_id))
    error_message = "single_tenant_id must match ^[a-z0-9][a-z0-9_-]{1,62}$."
  }
}

variable "oidc_issuer" {
  description = "HTTPS OIDC issuer URL when auth_mode == 'oauth_jwt' (e.g. https://accounts.google.com or Entra ID / Okta issuer)."
  type        = string
  default     = ""
}

variable "oidc_audience" {
  description = "Expected JWT audience (aud) when auth_mode == 'oauth_jwt'."
  type        = string
  default     = ""
}

variable "jwks_url" {
  description = "Optional explicit HTTPS JWKS endpoint; if omitted, discovered from oidc_issuer."
  type        = string
  default     = ""
}

variable "tenant_claim" {
  description = "Verified JWT claim name mapping callers to isolated GCS tenant folders (e.g. tenant_id, tid, hd)."
  type        = string
  default     = "tenant_id"
}

variable "iap_audience" {
  description = "Expected IAP JWT audience when auth_mode == 'iap'."
  type        = string
  default     = ""
}

variable "allowed_tenants" {
  description = "Optional explicit allowlist of tenant IDs permitted to access this MCP endpoint (recommended for oauth_jwt and google_oauth)."
  type        = list(string)
  default     = []
}

variable "oauth_client_ids" {
  description = "Optional explicit allowlist of OAuth 2.0 client IDs (aud/azp) permitted in google_oauth mode."
  type        = list(string)
  default     = []
}

variable "subject_tenant_map" {
  description = "Optional map of verified user email/sub to tenant slug (KC_MCP_SUBJECT_TENANT_MAP)."
  type        = map(string)
  default     = {}
}

variable "initial_tenants" {
  description = "Tenant slugs for which isolated GCS Managed Folders (tenants/<slug>/) are pre-provisioned."
  type        = list(string)
  default     = ["default-tenant"]

  validation {
    condition     = alltrue([for t in var.initial_tenants : can(regex("^[a-z0-9][a-z0-9_-]{1,62}$", t))])
    error_message = "Every entry in initial_tenants must match ^[a-z0-9][a-z0-9_-]{1,62}$."
  }
}

variable "allow_unauthenticated_invoker" {
  description = "Disable Cloud Run's front-door IAM invoker check (invoker_iam_disabled = true) ONLY when auth_mode is 'oauth_jwt' or 'google_oauth' so Cloud Run delegates Bearer token verification to in-app auth without requiring an allUsers IAM binding. Keep false for IAM/IAP deployments."
  type        = bool
  default     = false

  validation {
    condition     = !var.allow_unauthenticated_invoker || contains(["oauth_jwt", "google_oauth"], var.auth_mode)
    error_message = "allow_unauthenticated_invoker may only be true when auth_mode is 'oauth_jwt' or 'google_oauth'."
  }
}

variable "allow_writes" {
  description = "Enable write and raw-capture MCP tools (kc_write_note restricted to wiki/ with CAS + deterministic index/log bookkeeping, and create-only kc_capture_raw under raw/)."
  type        = bool
  default     = false
}

variable "enable_compiler_worker" {
  description = "Provision an optional least-privilege Cloud Run v2 Job running compiler_worker.py (google-genai on Vertex AI) and expose kc_start_compile / kc_get_compile_status when allow_writes is also true."
  type        = bool
  default     = false

  validation {
    condition     = !var.enable_compiler_worker || var.allow_writes
    error_message = "enable_compiler_worker requires allow_writes = true."
  }
}

variable "worker_container_image" {
  description = "Container image URI built via deploy/cloudrun-mcp/cloudbuild.worker.yaml (required when enable_compiler_worker = true)."
  type        = string
  default     = ""
}

variable "compiler_model" {
  description = "Vertex AI model used by the optional async compiler worker (default gemini-3.8-flash)."
  type        = string
  default     = "gemini-3.8-flash"
}

variable "compiler_vertex_location" {
  description = "Vertex AI location for the optional async compiler worker (default global)."
  type        = string
  default     = "global"
}

variable "enable_shared_patterns" {
  description = "Expose an optional read-only shared/ patterns plane inside the vault bucket."
  type        = bool
  default     = true
}

variable "ingress" {
  description = "Cloud Run ingress policy: INGRESS_TRAFFIC_ALL, INGRESS_TRAFFIC_INTERNAL_ONLY, or INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER."
  type        = string
  default     = "INGRESS_TRAFFIC_ALL"

  validation {
    condition = contains(
      ["INGRESS_TRAFFIC_ALL", "INGRESS_TRAFFIC_INTERNAL_ONLY", "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"],
      var.ingress
    )
    error_message = "Invalid Cloud Run ingress policy."
  }
}

variable "kms_key_name" {
  description = "Optional Cloud KMS CryptoKey resource ID for CMEK encryption on the GCS vault bucket."
  type        = string
  default     = ""
}

variable "min_instances" {
  description = "Minimum Cloud Run instances (0 for scale-to-zero; 1 for sub-second warm MCP responses)."
  type        = number
  default     = 0
}

variable "max_instances" {
  description = "Maximum Cloud Run instances."
  type        = number
  default     = 10
}
