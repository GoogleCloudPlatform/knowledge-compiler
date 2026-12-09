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

output "service_url" {
  description = "Base HTTPS URL of the deployed Cloud Run service."
  value       = google_cloud_run_v2_service.mcp.uri
}

output "mcp_endpoint_url" {
  description = "Streamable HTTP MCP endpoint URL (`POST /mcp`)."
  value       = "${google_cloud_run_v2_service.mcp.uri}/mcp"
}

output "graph_viewer_url" {
  description = "Authenticated 2D/3D WebGL knowledge graph viewer URL (`GET /graph`)."
  value       = "${google_cloud_run_v2_service.mcp.uri}/graph"
}

output "vault_bucket_name" {
  description = "Versioned GCS bucket storing tenant-isolated OKF vaults."
  value       = google_storage_bucket.vault.name
}

output "runtime_service_account" {
  description = "Least-privilege Cloud Run runtime service account email."
  value       = google_service_account.mcp_runtime.email
}

output "compiler_worker_job_name" {
  description = "Full Cloud Run v2 Job resource name when enable_compiler_worker = true, else empty."
  value       = var.enable_compiler_worker ? google_cloud_run_v2_job.compiler_worker[0].id : ""
}

output "mcp_client_config_snippet" {
  description = "Ready-to-paste Agent Plugins 1.0.0 mcp.json configuration for Streamable HTTP MCP clients."
  value       = <<-EOT
{
  "$schema": "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json",
  "mcpServers": {
    "knowledge-compiler": {
      "type": "streamable-http",
      "url": "${google_cloud_run_v2_service.mcp.uri}/mcp",
      "headers": {
        "Authorization": "Bearer <YOUR_OIDC_OR_OAUTH_TOKEN>"
      }
    }
  }
}
EOT
}
