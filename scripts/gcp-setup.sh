#!/usr/bin/env bash
# GCP VM provisioning reference for Radar (DESIGN.md §2, §11, §13).
# Sized for the Rp 500,000 hard cap: e2-medium in Jakarta (asia-southeast2), 30 GB disk, IAP-only SSH.
set -euo pipefail

PROJECT_ID="${PROJECT_ID:?Set PROJECT_ID}"
ZONE="asia-southeast2-a"
REGION="asia-southeast2"
VM_NAME="radar-vm"
SA_NAME="radar-vm-sa"

gcloud config set project "$PROJECT_ID"

# 1. Dedicated least-privilege service account (logging only; no bucket/Editor role)
gcloud iam service-accounts create "$SA_NAME" \
  --display-name="Radar VM Least-Privilege SA" || true

gcloud projects add-iam-policy-binding "$PROJECT_ID" \
  --member="serviceAccount:${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/logging.logWriter"

# 2. IAP-only SSH firewall rule (block public port 22 and all other inbound)
gcloud compute firewall-rules create allow-iap-ssh-radar \
  --direction=INGRESS \
  --action=ALLOW \
  --rules=tcp:22 \
  --source-ranges=35.235.240.0/20 \
  --target-tags=radar-vm || true

# 3. Instance schedules (free). The Compute Engine service agent needs permission to start/stop
#    VMs, or the schedules silently do nothing.
PROJECT_NUMBER="$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')"
gcloud projects add-iam-policy-binding "$PROJECT_ID"   --member="serviceAccount:service-${PROJECT_NUMBER}@compute-system.iam.gserviceaccount.com"   --role="roles/compute.instanceAdmin.v1"

# 3a. Hard stop when the event window ends (6 Dec 06:00 WIB), so a forgotten VM can't drain the
#     Rp 500,000 budget. Attached at creation below.
gcloud compute resource-policies create instance-schedule radar-event-stop   --region="$REGION"   --vm-stop-schedule="0 6 6 12 *"   --timezone="Asia/Jakarta" || true

# 3b. 6-14 Dec: start daily 10:00-11:00 WIB for evidence snapshots. Swap it in after 6 Dec (below).
gcloud compute resource-policies create instance-schedule radar-post-event-daily   --region="$REGION"   --vm-start-schedule="0 10 * * *"   --vm-stop-schedule="0 11 * * *"   --timezone="Asia/Jakarta" || true

# 4. Create e2-medium VM in Jakarta (30 GB pd-balanced, Ubuntu 24.04 LTS, OS Login)
gcloud compute instances create "$VM_NAME"   --zone="$ZONE"   --machine-type=e2-medium   --image-family=ubuntu-2404-lts-amd64   --image-project=ubuntu-os-cloud   --boot-disk-size=30GB   --boot-disk-type=pd-balanced   --service-account="${SA_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"   --scopes=https://www.googleapis.com/auth/logging.write   --tags=radar-vm   --metadata=enable-oslogin=TRUE   --resource-policies=radar-event-stop

cat <<EON
VM created with an automatic stop at 6 Dec 06:00 WIB.

Next, on the VM (connect via IAP tunnel):
  gcloud compute ssh ${VM_NAME} --zone=${ZONE} --tunnel-through-iap -- -L 8080:localhost:8080
  git clone <your repo> radar && cd radar      # or: gcloud compute scp --recurse
  bash scripts/vm-bootstrap.sh                 # Docker, swap, folders, secrets in .env
  # add your API keys to .env, then:
  sudo docker compose up -d --build

After the VM stops on 6 Dec, switch to the daily snapshot schedule:
  gcloud compute instances remove-resource-policies ${VM_NAME} --zone=${ZONE} --resource-policies=radar-event-stop
  gcloud compute instances add-resource-policies ${VM_NAME} --zone=${ZONE} --resource-policies=radar-post-event-daily
EON
