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

locals {
  resolved_bucket_name = var.bucket_name != "" ? var.bucket_name : "${var.project_id}-kc-mcp-vault"
  required_apis = toset([
    "run.googleapis.com",
    "storage.googleapis.com",
    "artifactregistry.googleapis.com",
    "cloudbuild.googleapis.com",
    "iam.googleapis.com",
  ])
  storage_role = var.allow_writes ? "roles/storage.objectUser" : "roles/storage.objectViewer"
}

resource "google_project_service" "apis" {
  for_each           = local.required_apis
  project            = var.project_id
  service            = each.value
  disable_on_destroy = false
}

resource "google_artifact_registry_repository" "mcp_images" {
  project       = var.project_id
  location      = var.region
  repository_id = var.service_name
  format        = "DOCKER"
  description   = "Container images for the tenant-isolated Knowledge Compiler MCP Server."

  depends_on = [google_project_service.apis]
}

resource "google_service_account" "mcp_runtime" {
  project      = var.project_id
  account_id   = substr("${var.service_name}-sa", 0, 30)
  display_name = "Knowledge Compiler MCP Runtime SA"
  description  = "Least-privilege runtime identity for the Knowledge Compiler Cloud Run MCP Server."

  depends_on = [google_project_service.apis]
}

resource "google_storage_bucket" "vault" {
  project                     = var.project_id
  name                        = local.resolved_bucket_name
  location                    = var.region
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = false

  versioning {
    enabled = true
  }

  dynamic "encryption" {
    for_each = var.kms_key_name != "" ? [1] : []
    content {
      default_kms_key_name = var.kms_key_name
    }
  }

  depends_on = [google_project_service.apis]
}

# Pre-provision isolated GCS Managed Folders for each initial tenant.
resource "google_storage_managed_folder" "tenants" {
  for_each      = toset(var.initial_tenants)
  bucket        = google_storage_bucket.vault.name
  name          = "tenants/${each.value}/"
  force_destroy = false
}

resource "google_storage_managed_folder" "shared" {
  count         = var.enable_shared_patterns ? 1 : 0
  bucket        = google_storage_bucket.vault.name
  name          = "shared/"
  force_destroy = false
}

resource "google_storage_bucket_iam_member" "runtime_vault_access" {
  bucket = google_storage_bucket.vault.name
  role   = local.storage_role
  member = "serviceAccount:${google_service_account.mcp_runtime.email}"
}

resource "google_project_iam_member" "runtime_logging" {
  project = var.project_id
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:${google_service_account.mcp_runtime.email}"
}

resource "google_cloud_run_v2_service" "mcp" {
  project              = var.project_id
  name                 = var.service_name
  location             = var.region
  ingress              = var.ingress
  deletion_protection  = false
  invoker_iam_disabled = var.allow_unauthenticated_invoker && contains(["oauth_jwt", "google_oauth"], var.auth_mode)

  template {
    service_account = google_service_account.mcp_runtime.email

    scaling {
      min_instance_count = var.min_instances
      max_instance_count = var.max_instances
    }

    containers {
      image = var.container_image

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
        cpu_idle = true
      }

      env {
        name  = "GOOGLE_CLOUD_PROJECT"
        value = var.project_id
      }
      env {
        name  = "KC_MCP_GCS_BUCKET"
        value = google_storage_bucket.vault.name
      }
      env {
        name  = "KC_MCP_AUTH_MODE"
        value = var.auth_mode
      }
      env {
        name  = "KC_MCP_SINGLE_TENANT_ID"
        value = var.single_tenant_id
      }
      env {
        name  = "KC_MCP_OIDC_ISSUER"
        value = var.oidc_issuer
      }
      env {
        name  = "KC_MCP_OIDC_AUDIENCE"
        value = var.oidc_audience
      }
      env {
        name  = "KC_MCP_JWKS_URL"
        value = var.jwks_url
      }
      env {
        name  = "KC_MCP_TENANT_CLAIM"
        value = var.auth_mode == "google_oauth" && var.tenant_claim == "tenant_id" ? "hd" : var.tenant_claim
      }
      env {
        name  = "KC_MCP_IAP_AUDIENCE"
        value = var.iap_audience
      }
      env {
        name  = "KC_MCP_ALLOWED_TENANTS"
        value = join(",", var.allowed_tenants)
      }
      env {
        name  = "KC_MCP_OAUTH_CLIENT_IDS"
        value = join(",", var.oauth_client_ids)
      }
      env {
        name  = "KC_MCP_SUBJECT_TENANT_MAP"
        value = length(var.subject_tenant_map) > 0 ? jsonencode(var.subject_tenant_map) : ""
      }
      env {
        name  = "KC_MCP_ALLOW_WRITES"
        value = tostring(var.allow_writes)
      }
      env {
        name  = "KC_MCP_ENABLE_SHARED_PATTERNS"
        value = tostring(var.enable_shared_patterns)
      }

      startup_probe {
        http_get {
          path = "/health"
          port = 8080
        }
        initial_delay_seconds = 2
        period_seconds        = 5
        failure_threshold     = 5
      }

      liveness_probe {
        http_get {
          path = "/health"
          port = 8080
        }
        period_seconds = 30
      }
    }
  }

  depends_on = [
    google_project_service.apis,
    google_storage_bucket_iam_member.runtime_vault_access,
  ]
}
