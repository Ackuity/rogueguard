#!/usr/bin/env bash
# rogueguard — deploy the eBPF sensor (DNS-aware domain allowlist) to AKS, one-shot
# pinned model. New or existing cluster.
#
# AUTH: never paste a user password. Authenticate with YOUR identity first:
#   az login                        # interactive (your account, with MFA)
#   az login --use-device-code      # headless/remote
#   az login --service-principal -u <appId> -p <secret|cert> --tenant <tenantId>   # CI/CD
# Do not hardcode credentials in this file or pass them on the command line.
#
# Run from the rogueguard/ repo root (this script lives in examples/aks-one-shot/). It is an
# Azure (AKS + ACR) example of the one-shot pinned deployment; the resident
# DaemonSet in deploy/kubernetes/daemonset.yaml is the recommended deployment.
#
# PINNED DEPLOYMENT (no resident privileged pod): for every node that runs
# agent pods, the script runs a short loader Job that loads the eBPF programs,
# pins them in the node's /sys/fs/bpf/rogueguard and exits. Enforcement stays
# in the kernel. Optionally a low-privilege events reader (CAP_BPF only) prints
# decisions. ACTION=uninstall runs a Job per node that removes the pins.
#   ACTION=install    (default) install, re-scope or upgrade, no enforcement gap
#   ACTION=status     show what is installed on each node
#   ACTION=uninstall  detach everything and remove the events reader
#
# Interactive (in a terminal, with nothing set): the script looks up clusters,
# registries, built images and agent pods, asks the rest as numbered menus,
# shows the equivalent one-line command, and deploys after you confirm:
#   bash examples/aks-one-shot/deploy-aks.sh
#
# New cluster (resource group, registry, AKS, sensor):
#   AGENT_SELECTOR=app=my-agent bash examples/aks-one-shot/deploy-aks.sh
#
# Existing cluster (only builds the image and deploys the sensor):
#   EXISTING=1 RG=my-rg AKS=my-aks ACR=myacr AGENT_SELECTOR=app=my-agent \
#     bash examples/aks-one-shot/deploy-aks.sh
#   EXISTING=1 IMAGE=myreg.io/rogueguard:pin-0.4 AGENT_SELECTOR=app=my-agent \
#     bash examples/aks-one-shot/deploy-aks.sh          # any cluster in the current kubectl context
#
# Remove it from every node:
#   ACTION=uninstall EXISTING=1 IMAGE=myreg.io/rogueguard:pin-0.4 bash examples/aks-one-shot/deploy-aks.sh
#
# Preview the rendered manifests without changing anything:
#   DRY_RUN=1 EXISTING=1 AGENT_SELECTOR=app=my-agent bash examples/aks-one-shot/deploy-aks.sh
#
# Settings (environment variables):
#   EXISTING=1        deploy to an existing cluster; never creates RG/ACR/AKS
#   RG, LOC, AKS      resource group, region, cluster name. Existing cluster:
#                     credentials are fetched only if AKS is set; otherwise
#                     the current kubectl context (or KUBE_CONTEXT) is used.
#   ACR               registry name. New cluster: reuses an ackuityacr* registry
#                     in RG if one exists, else creates one. Existing cluster:
#                     must already exist (or set IMAGE instead).
#   IMAGE             prebuilt image ref; skips the build entirely
#   IMG_TAG           tag to build (default below). Use a new tag per change:
#                     nodes do not re-pull a cached tag.
#   ATTACH_ACR=1      existing cluster: grant the cluster pull access to ACR
#                     (needs Owner / User Access Administrator on the registry)
#   PULL_SECRET       name of an image pull secret in ackuity-system to use
#   KUBE_CONTEXT      kubectl context to use (existing cluster, without RG/AKS)
#   AGENT_SELECTOR    label selector of the agent pods to protect, e.g. app=agent
#   AGENT_NAMESPACE   namespace of the agent pods (default: all namespaces)
#   AGENT_PODS        specific agent pod names in AGENT_NAMESPACE, space-separated
#                     (instead of AGENT_SELECTOR)
#   AGENT_CGROUPS     extra cgroups as <node>=<path>, space-separated
#   SENSOR_MODE       observe (default) | block | auto
#   AGENT_CONTAINER   only protect containers with this name (default: all
#                     containers of the agent pods except SKIP_CONTAINERS)
#   SKIP_CONTAINERS   container names never protected, space-separated (default: none)
#   ALLOW_RULES       static allowlist, space-separated proto,cidr,port entries,
#                     e.g. "tcp,10.0.0.0/16,5432 udp,10.0.0.10,53" (port 0 = any)
#   ALLOW_IPS         shorthand: IPv4 addresses allowed on any port
#   ALLOW_DNS=0       do not pass the cluster DNS service IP as --dns
#   NO_DEFAULT_DENYLIST=1  drop the built-in exec denylist (curl, wget, ...)
#   ALLOW_FQDNS       allowed names, space-separated: exact (api.openai.com)
#                     or subdomain wildcard ('*.githubusercontent.com')
#   FQDN_MIN_TTL      shortest time in seconds a learned IP stays allowed (default 60)
#   DENY_TOOLS        extra exec denylist names, space-separated
#   NODES, VMSIZE     new cluster only
#   ACTION            install (default) | status | uninstall
#   EVENTS            1 (default): run the low-privilege events reader; 0: don't
#   TARGET_NODES      status/uninstall: nodes to act on, space-separated
#                     (default: nodes labelled ackuity.io/rogueguard=installed,
#                     or every Linux amd64 node if none is labelled)
#   DRY_RUN=1         print the rendered manifests to stdout and exit
#   INTERACTIVE       auto (default: ask when run in a terminal and the target
#                     or agents are not given) | 1 (always ask) | 0 (never ask)
set -euo pipefail

AKS_SET=${AKS:+1}     # was AKS given explicitly (before defaults apply)?
EXISTING_SET=${EXISTING:+1}
MODE_SET=${SENSOR_MODE:+1}
ACTION_SET=${ACTION:+1}
EVENTS_SET=${EVENTS:+1}
ACTION=${ACTION:-install}
EVENTS=${EVENTS:-1}
TARGET_NODES=${TARGET_NODES:-}
EXISTING=${EXISTING:-0}
DRY_RUN=${DRY_RUN:-0}
RG=${RG:-ackuity-rg-1}
LOC=${LOC:-eastus2}
AKS=${AKS:-ackuity-aks}
ACR=${ACR:-}
IMAGE=${IMAGE:-}
IMG_TAG=${IMG_TAG:-pin-0.4}
ATTACH_ACR=${ATTACH_ACR:-0}
PULL_SECRET=${PULL_SECRET:-}
KUBE_CONTEXT=${KUBE_CONTEXT:-}
NODES=${NODES:-2}
VMSIZE=${VMSIZE:-Standard_D4s_v6}
AGENT_SELECTOR=${AGENT_SELECTOR:-}
AGENT_NAMESPACE=${AGENT_NAMESPACE:-}
AGENT_CGROUPS=${AGENT_CGROUPS:-}
AGENT_PODS=${AGENT_PODS:-}
INTERACTIVE=${INTERACTIVE:-auto}
TMP_KUBECONFIG=""
SENSOR_MODE=${SENSOR_MODE:-observe}
AGENT_CONTAINER=${AGENT_CONTAINER:-}
SKIP_CONTAINERS=${SKIP_CONTAINERS:-}
ALLOW_RULES=${ALLOW_RULES:-}
ALLOW_IPS=${ALLOW_IPS:-}
NO_DEFAULT_DENYLIST=${NO_DEFAULT_DENYLIST:-0}
ALLOW_FQDNS=${ALLOW_FQDNS:-}
FQDN_MIN_TTL=${FQDN_MIN_TTL:-60}
ALLOW_DNS=${ALLOW_DNS:-1}
DENY_TOOLS=${DENY_TOOLS:-}
NS=ackuity-system
BASE_MANIFEST=examples/aks-one-shot/rogueguard-base.yaml
JOB_MANIFEST=examples/aks-one-shot/rogueguard-job.yaml
EVENTS_MANIFEST=examples/aks-one-shot/rogueguard-events.yaml
INSTALLED_LABEL=ackuity.io/rogueguard

# progress goes to stderr so DRY_RUN stdout is pure YAML
log()  { echo ">> $*" >&2; }
K=(kubectl)
[[ -n "$KUBE_CONTEXT" ]] && K+=(--context "$KUBE_CONTEXT")
warn() { echo "!! $*" >&2; }
die()  { echo "error: $*" >&2; exit 1; }

[[ -f "$JOB_MANIFEST" ]] || die "run from the rogueguard/ repo root ($JOB_MANIFEST not found)"
command -v kubectl >/dev/null || die "kubectl not found"

need_az() {
  command -v az >/dev/null || die "az CLI not found"
  az account show >/dev/null 2>&1 || die "run 'az login' first (see header)"
  log "Using subscription: $(az account show --query name -o tsv)"
}

# ---------------------------------------------------------- interactive setup
# Looks up what it can (clusters, registries, built images, agent pods and
# their labels) and asks the rest as menus. Only settings not already given as
# environment variables are asked. Reads answers from the terminal; prompts go
# to stderr, so DRY_RUN output stays pure YAML.

TAG_PREFIX="pin-"
SYSTEM_NS='kube-system|kube-public|kube-node-lease|ackuity-system|gatekeeper-system|calico-system|tigera-operator|cert-manager'

say() { echo "$*" >&2; }

# choose VAR "question" DEFAULT_INDEX option...  -> VAR = chosen option text
choose() {
  local __var=$1 __q=$2 __def=$3 __a __i __o
  shift 3
  say ""
  say "?? $__q"
  __i=1
  for __o in "$@"; do say "   $__i) $__o"; __i=$((__i + 1)); done
  while :; do
    read -r -p "   choice [$__def]: " __a </dev/tty
    __a=${__a:-$__def}
    if [[ "$__a" =~ ^[0-9]+$ ]] && (( 10#$__a >= 1 && 10#$__a <= $# )); then
      __i=1
      for __o in "$@"; do
        if [[ $__i == "$__a" ]]; then printf -v "$__var" '%s' "$__o"; return 0; fi
        __i=$((__i + 1))
      done
    fi
    say "   enter a number from 1 to $#"
  done
}

# choose_many VAR "question" option...  -> VAR = chosen options, space-separated
choose_many() {
  local __var=$1 __q=$2 __a __k __i __o __sel __ok
  shift 2
  say ""
  say "?? $__q"
  __i=1
  for __o in "$@"; do say "   $__i) $__o"; __i=$((__i + 1)); done
  while :; do
    read -r -p "   numbers separated by spaces, or 'all' [all]: " __a </dev/tty
    __a=${__a:-all}
    __sel=""
    __ok=1
    if [[ "$__a" == all ]]; then
      __sel="$*"
    else
      for __k in $__a; do
        if [[ "$__k" =~ ^[0-9]+$ ]] && (( 10#$__k >= 1 && 10#$__k <= $# )); then
          __i=1
          for __o in "$@"; do [[ $__i == "$__k" ]] && __sel="$__sel $__o"; __i=$((__i + 1)); done
        else
          __ok=0
        fi
      done
    fi
    if [[ $__ok == 1 && -n "$__sel" ]]; then
      printf -v "$__var" '%s' "${__sel# }"
      return 0
    fi
    say "   enter numbers from 1 to $#, or 'all'"
  done
}

# prompt VAR "question" DEFAULT  -> VAR = answer, or DEFAULT on Enter
prompt() {
  local __var=$1 __q=$2 __def=${3:-} __a
  say ""
  read -r -p "?? $__q${__def:+ [$__def]}: " __a </dev/tty
  printf -v "$__var" '%s' "${__a:-$__def}"
}

pick_cluster() {
  local opts=() n g c
  if [[ $HAVE_AZ == 1 ]]; then
    while IFS=$'\t' read -r n g; do
      [[ -n "$n" ]] && opts+=("AKS cluster $n (resource group $g)")
    done < <(az aks list --query "[].[name,resourceGroup]" -o tsv 2>/dev/null)
  fi
  while read -r c; do
    [[ -n "$c" ]] && opts+=("kubectl context $c")
  done < <(kubectl config get-contexts -o name 2>/dev/null)
  [[ ${#opts[@]} -gt 0 ]] || die "no AKS clusters or kubectl contexts found"
  choose T "Which cluster?" 1 "${opts[@]}"
  case "$T" in
    "AKS cluster "*)
      T=${T#AKS cluster }
      AKS=${T%% (resource group *}
      RG=${T##* (resource group }
      RG=${RG%)}
      AKS_SET=1 ;;
    *) KUBE_CONTEXT=${T#kubectl context } ;;
  esac
}

pick_image() {
  local regs=() r tags=() t opts=() def=1 i=1 login
  if [[ $HAVE_AZ != 1 ]]; then
    prompt IMAGE "Sensor image reference (e.g. myreg.azurecr.io/rogueguard:$IMG_TAG)" ""
    [[ -n "$IMAGE" ]] || die "an image is required"
    return
  fi
  if [[ -n "$ACR" ]]; then
    regs=("$ACR")
  else
    while read -r r; do [[ -n "$r" ]] && regs+=("$r"); done < <(az acr list --query "[].name" -o tsv 2>/dev/null)
  fi
  if [[ ${#regs[@]} -eq 0 ]]; then
    prompt IMAGE "No container registry found. Sensor image reference" ""
    [[ -n "$IMAGE" ]] || die "an image is required"
    return
  fi
  if [[ ${#regs[@]} -eq 1 ]]; then
    ACR=${regs[0]}
  else
    # default to a registry that already holds rogueguard images
    for r in "${regs[@]}"; do
      if az acr repository show -n "$r" --repository rogueguard >/dev/null 2>&1; then def=$i; break; fi
      i=$((i + 1))
    done
    choose ACR "Which container registry holds (or should hold) the sensor image?" "$def" "${regs[@]}"
  fi
  login=$(az acr show -n "$ACR" --query loginServer -o tsv)
  while read -r t; do
    [[ "$t" == "$TAG_PREFIX"* ]] && tags+=("$t")
  done < <(az acr repository show-tags -n "$ACR" --repository rogueguard --orderby time_desc -o tsv 2>/dev/null)
  for t in ${tags[@]+"${tags[@]}"}; do opts+=("Use image already built: $login/rogueguard:$t"); done
  opts+=("Build a new image from this folder")
  choose T "Sensor image" 1 "${opts[@]}"
  case "$T" in
    "Use image already built: "*) IMAGE=${T#Use image already built: } ;;
    *)
      prompt IMG_TAG "Tag for the new image (use a new tag for every code change)" "$IMG_TAG"
      for t in ${tags[@]+"${tags[@]}"}; do
        [[ "$t" == "$IMG_TAG" ]] && warn "tag $IMG_TAG already exists; nodes that cached it will not pick up the rebuild"
      done ;;
  esac
}

pick_agents() {
  local nss=() n rows=() r name node conts lbl labels="" podnames=() cands=() c opts=() sel
  while read -r n; do [[ -n "$n" ]] && nss+=("$n"); done < <("${KQ[@]}" get pods -A \
    --field-selector=status.phase=Running \
    -o jsonpath='{range .items[*]}{.metadata.namespace}{"\n"}{end}' 2>/dev/null |
    sort -u | grep -v -x -E "$SYSTEM_NS" || true)
  [[ ${#nss[@]} -gt 0 ]] || die "no running workload pods outside system namespaces; deploy the agents first"
  if [[ -n "$AGENT_NAMESPACE" ]]; then
    :
  elif [[ ${#nss[@]} -eq 1 ]]; then
    AGENT_NAMESPACE=${nss[0]}
    say ""
    say "Agent namespace: $AGENT_NAMESPACE (the only namespace with workloads)"
  else
    choose AGENT_NAMESPACE "Which namespace runs the agent pods?" 1 "${nss[@]}"
  fi

  while read -r r; do [[ -n "$r" ]] && rows+=("$r"); done < <("${KQ[@]}" -n "$AGENT_NAMESPACE" get pods \
    --field-selector=status.phase=Running \
    -o jsonpath='{range .items[*]}{.metadata.name}|{.spec.nodeName}|{range .spec.containers[*]}{.name} {end}|{.metadata.labels}{"\n"}{end}')
  [[ ${#rows[@]} -gt 0 ]] || die "no running pods in $AGENT_NAMESPACE"
  say ""
  say "Running pods in $AGENT_NAMESPACE:"
  for r in "${rows[@]}"; do
    IFS='|' read -r name node conts lbl <<< "$r"
    podnames+=("$name")
    say "   - $name  (node $node; containers: ${conts% })"
    labels="$labels$(echo "$lbl" | tr -d '{}' |
      awk -v RS=',' -F'":"' '{ if (NF == 2) { k = $1; v = $2; gsub(/["\n]/, "", k); gsub(/["\n]/, "", v); print k "=" v } }')"$'\n'
  done
  while read -r c; do [[ -n "$c" ]] && cands+=("$c"); done < <(echo "$labels" | grep . |
    grep -v -E '^(pod-template-hash|controller-revision-hash|pod-template-generation|statefulset.kubernetes.io/pod-name|apps.kubernetes.io/pod-index|topology.kubernetes.io/)' |
    sort | uniq -c | sort -rn | awk '{ print $2 " (" $1 (($1 > 1) ? " pods)" : " pod)") }' || true)
  for c in ${cands[@]+"${cands[@]}"}; do opts+=("Pods with label $c"); done
  opts+=("Choose specific pods")
  choose T "Which pods are the agents? (a label is best: re-runs find recreated pods)" 1 "${opts[@]}"
  case "$T" in
    "Pods with label "*) T=${T#Pods with label }; AGENT_SELECTOR=${T% (*} ;;
    *) choose_many sel "Select the agent pods" "${podnames[@]}"; AGENT_PODS=$sel ;;
  esac
}

interactive_setup() {
  local T cur opts=() cmd ok
  HAVE_AZ=0
  if command -v az >/dev/null && az account show >/dev/null 2>&1; then HAVE_AZ=1; fi
  say ""
  say "rogueguard deploy. Press Enter to accept [defaults]."
  if [[ $HAVE_AZ == 1 ]]; then
    say "Azure subscription: $(az account show --query name -o tsv)"
  else
    say "Azure CLI not logged in: AKS and registry lookups are skipped ('az login' enables them)."
  fi

  # 0. action
  if [[ -z "$ACTION_SET" ]]; then
    choose T "What do you want to do?" 1 \
      "install - install or update rogueguard (pins enforcement in the kernel)" \
      "status - show what is installed on each node" \
      "uninstall - remove rogueguard from the nodes (detaches everything)"
    ACTION=${T%% *}
  fi
  [[ "$ACTION" == install ]] || EXISTING=1

  # 1. target cluster
  if [[ -z "$EXISTING_SET$AKS_SET$KUBE_CONTEXT" ]]; then
    cur=$(kubectl config current-context 2>/dev/null || true)
    [[ -n "$cur" ]] && opts+=("Existing cluster: current kubectl context ($cur)")
    opts+=("Existing cluster: choose an AKS cluster or kubectl context")
    [[ $HAVE_AZ == 1 && "$ACTION" == install ]] && opts+=("New AKS cluster (creates resource group, registry and cluster)")
    choose T "Where should the sensor be deployed?" 1 "${opts[@]}"
    case "$T" in
      *"current kubectl context"*) EXISTING=1; KUBE_CONTEXT=$cur ;;
      Existing*) EXISTING=1; pick_cluster ;;
      *)
        EXISTING=0
        prompt RG "Resource group" "$RG"
        prompt AKS "Cluster name" "$AKS"
        AKS_SET=1
        prompt LOC "Region" "$LOC"
        prompt NODES "Node count" "$NODES"
        prompt VMSIZE "VM size (you need vCPU quota for its family)" "$VMSIZE" ;;
    esac
  fi

  # kubectl for the questions below, without touching your kubeconfig
  KQ=(kubectl)
  if [[ -n "$KUBE_CONTEXT" ]]; then
    KQ+=(--context "$KUBE_CONTEXT")
  elif [[ "$EXISTING" == 1 && -n "$AKS_SET" ]]; then
    need_az
    TMP_KUBECONFIG=$(mktemp)
    trap 'rm -f "$TMP_KUBECONFIG"' EXIT
    az aks get-credentials -g "$RG" -n "$AKS" --file "$TMP_KUBECONFIG" --overwrite-existing >/dev/null 2>&1 ||
      die "cannot get credentials for cluster $AKS in $RG"
    KQ+=(--kubeconfig "$TMP_KUBECONFIG")
  fi

  # 2. image (a new cluster builds into its own registry automatically)
  if [[ "$EXISTING" == 1 && -z "$IMAGE" && "$DRY_RUN" != 1 ]]; then
    pick_image
  fi

  # 3. agent pods
  if [[ "$ACTION" == install && -z "$AGENT_SELECTOR$AGENT_PODS$AGENT_CGROUPS" ]]; then
    if [[ "$EXISTING" == 1 ]]; then
      pick_agents
    else
      say ""
      say "A new cluster has no agent pods yet: give their label now; if none are running"
      say "after the cluster is created, deploy them and re-run this script."
      prompt AGENT_SELECTOR "Label selector of the agent pods (e.g. app=agent)" ""
      [[ -n "$AGENT_SELECTOR" ]] || die "an agent label is required"
    fi
  fi

  # 4. mode
  if [[ "$ACTION" == install && -z "$MODE_SET" ]]; then
    choose T "Enforcement mode" 1 \
      "observe - log what would be blocked, block nothing (recommended first)" \
      "block - deny and log"
    SENSOR_MODE=${T%% *}
  fi

  # 5. allowed domains
  if [[ "$ACTION" == install && -z "$ALLOW_FQDNS" ]]; then
    say ""
    say "Allowed domains: exact names (api.openai.com) or subdomain wildcards (*.github.com;"
    say "matches subdomains only, not github.com itself). Separate with spaces."
    set -f
    prompt ALLOW_FQDNS "Allowed domains (Enter for none)" ""
    set +f
  fi

  # 6. events reader
  if [[ "$ACTION" == install && -z "$EVENTS_SET" ]]; then
    choose T "Run the events reader on these nodes? (low privilege: CAP_BPF only)" 1 \
      "yes - print every decision to kubectl logs" \
      "no - enforce only"
    [[ "$T" == yes* ]] && EVENTS=1 || EVENTS=0
  fi

  # summary
  cmd="ACTION=$ACTION EXISTING=$EXISTING"
  [[ -n "$AKS_SET" ]] && cmd="$cmd RG=$RG AKS=$AKS"
  [[ -n "$KUBE_CONTEXT" ]] && cmd="$cmd KUBE_CONTEXT=$KUBE_CONTEXT"
  if [[ -n "$IMAGE" ]]; then
    cmd="$cmd IMAGE=$IMAGE"
  elif [[ -n "$ACR" ]]; then
    cmd="$cmd ACR=$ACR IMG_TAG=$IMG_TAG"
  fi
  [[ "$EXISTING" == 0 ]] && cmd="$cmd LOC=$LOC NODES=$NODES VMSIZE=$VMSIZE"
  [[ -n "$AGENT_NAMESPACE" ]] && cmd="$cmd AGENT_NAMESPACE=$AGENT_NAMESPACE"
  [[ -n "$AGENT_SELECTOR" ]] && cmd="$cmd AGENT_SELECTOR=$AGENT_SELECTOR"
  [[ -n "$AGENT_PODS" ]] && cmd="$cmd AGENT_PODS=\"$AGENT_PODS\""
  [[ "$ACTION" == install ]] && cmd="$cmd SENSOR_MODE=$SENSOR_MODE EVENTS=$EVENTS"
  [[ "$ACTION" == install && -n "$ALLOW_FQDNS" ]] && cmd="$cmd ALLOW_FQDNS=\"$ALLOW_FQDNS\""
  [[ "$DRY_RUN" == 1 ]] && cmd="DRY_RUN=1 $cmd"
  say ""
  say "To repeat this without questions:"
  say "   $cmd bash examples/aks-one-shot/deploy-aks.sh"
  prompt ok "Proceed? (y/n)" "y"
  [[ "$ok" == [yY]* ]] || die "cancelled"
}

if [[ "$INTERACTIVE" == auto ]]; then
  INTERACTIVE=0
  if [[ -t 0 && -t 2 ]]; then
    # ask when the target or (for install) the agents are not given
    if [[ "$ACTION" == install && -z "$AGENT_SELECTOR$AGENT_PODS$AGENT_CGROUPS" ]] ||
       [[ -z "$EXISTING_SET$AKS_SET$KUBE_CONTEXT" ]] ||
       [[ "$EXISTING" == 1 && -z "$IMAGE$ACR" && "$DRY_RUN" != 1 ]]; then
      INTERACTIVE=1
    fi
  fi
fi
if [[ "$INTERACTIVE" == 1 ]]; then
  interactive_setup
  K=(kubectl)
  [[ -n "$KUBE_CONTEXT" ]] && K+=(--context "$KUBE_CONTEXT")
  [[ -n "$TMP_KUBECONFIG" ]] && K+=(--kubeconfig "$TMP_KUBECONFIG")
fi
case "$ACTION" in install|status|uninstall) ;; *) die "ACTION must be install, status or uninstall";; esac
case "$SENSOR_MODE" in observe|block|auto) ;; *) die "SENSOR_MODE must be observe, block or auto";; esac
if [[ "$ACTION" == install ]]; then
  [[ -n "$AGENT_SELECTOR$AGENT_PODS$AGENT_CGROUPS" ]] ||
    die "set AGENT_SELECTOR (label of the agent pods), AGENT_PODS or AGENT_CGROUPS, or run in a terminal to be asked"
else
  [[ "$EXISTING" == 1 ]] || die "ACTION=$ACTION needs an existing cluster (EXISTING=1)"
fi

# ---------------------------------------------------------------- infra / image

if [[ "$DRY_RUN" == 1 ]]; then
  IMAGE=${IMAGE:-IMAGE_NOT_BUILT_IN_DRY_RUN}
elif [[ "$EXISTING" == 1 ]]; then
  # Existing cluster: never create infrastructure.
  [[ "$ACTION" == install || -n "$IMAGE" ]] ||
    die "ACTION=$ACTION needs IMAGE=<registry>/rogueguard:<tag> (any built version)"
  if [[ -z "$IMAGE" ]]; then
    [[ -n "$ACR" ]] || die "existing cluster: set ACR (an existing registry) or IMAGE"
    need_az
    az acr show -n "$ACR" >/dev/null 2>&1 || die "registry $ACR not found"
    log "Building rogueguard:$IMG_TAG in $ACR"
    az acr build -r "$ACR" -t "rogueguard:$IMG_TAG" -f Dockerfile .
    IMAGE="$(az acr show -n "$ACR" --query loginServer -o tsv)/rogueguard:$IMG_TAG"
  fi
  if [[ "$ATTACH_ACR" == 1 ]]; then
    [[ -n "$ACR" && -n "$AKS_SET" ]] || die "ATTACH_ACR=1 needs ACR, RG and AKS"
    need_az
    log "Granting $AKS pull access to $ACR"
    az aks update -g "$RG" -n "$AKS" --attach-acr "$ACR" -o none
  fi
else
  # New cluster: create what is missing, reuse what exists.
  need_az
  if az group show -n "$RG" >/dev/null 2>&1; then
    EXISTING_LOC=$(az group show -n "$RG" --query location -o tsv)
    if [[ "$EXISTING_LOC" != "$LOC" ]]; then
      log "Resource group $RG already exists in $EXISTING_LOC; using that instead of $LOC"
      LOC="$EXISTING_LOC"
    fi
  else
    az group create -n "$RG" -l "$LOC" -o none
  fi

  if [[ -z "$ACR" ]]; then
    ACR=$(az acr list -g "$RG" --query "[?starts_with(name,'ackuityacr')] | [0].name" -o tsv 2>/dev/null || true)
    if [[ -n "$ACR" ]]; then
      log "Reusing registry $ACR"
    else
      ACR="ackuityacr$RANDOM"
    fi
  fi
  if ! az acr show -n "$ACR" >/dev/null 2>&1; then
    log "Creating registry $ACR"
    az acr create -n "$ACR" -g "$RG" --sku Basic -o none
  fi

  if [[ -z "$IMAGE" ]]; then
    log "Building rogueguard:$IMG_TAG in $ACR"
    az acr build -r "$ACR" -t "rogueguard:$IMG_TAG" -f Dockerfile .
    IMAGE="$(az acr show -n "$ACR" --query loginServer -o tsv)/rogueguard:$IMG_TAG"
  fi

  if az aks show -g "$RG" -n "$AKS" >/dev/null 2>&1; then
    log "Cluster $AKS already exists; not recreating it"
  else
    log "Creating cluster $AKS ($NODES x $VMSIZE)"
    az aks create -g "$RG" -n "$AKS" \
      --node-count "$NODES" --node-vm-size "$VMSIZE" \
      --os-sku Ubuntu --network-plugin azure \
      --enable-managed-identity --attach-acr "$ACR" \
      --generate-ssh-keys -o none
  fi
fi

# ------------------------------------------------------------- cluster access

# DRY_RUN never touches kubeconfig; it reads the current (or KUBE_CONTEXT) cluster.
if [[ "$DRY_RUN" != 1 && -z "$KUBE_CONTEXT" ]]; then
  if [[ "$EXISTING" != 1 || -n "$AKS_SET" ]]; then
    need_az
    az aks get-credentials -g "$RG" -n "$AKS" --overwrite-existing >&2
  fi
fi
CTX=${KUBE_CONTEXT:-$(kubectl config current-context 2>/dev/null || true)}
[[ -n "$TMP_KUBECONFIG" ]] && CTX="$AKS"
"${K[@]}" cluster-info >/dev/null 2>&1 || die "cannot reach the cluster in kubectl context '$CTX'"
log "Cluster: $CTX"

AMD64_NODES=$("${K[@]}" get nodes -l kubernetes.io/os=linux,kubernetes.io/arch=amd64 -o name | wc -l | tr -d ' ')
[[ "$AMD64_NODES" -gt 0 ]] || die "no Linux x86_64 (amd64) nodes; the sensor cannot run on this cluster"
log "Linux amd64 nodes: $AMD64_NODES"
"${K[@]}" get nodes -l kubernetes.io/os=linux,kubernetes.io/arch=amd64 \
  -o custom-columns=NODE:.metadata.name,KERNEL:.status.nodeInfo.kernelVersion,OS:.status.nodeInfo.osImage >&2

# ------------------------------------------------- agent containers -> cgroups

# Container cgroup under containerd + systemd cgroup driver (AKS):
#   /sys/fs/cgroup/kubepods.slice/kubepods-<qos>.slice/kubepods-<qos>-pod<uid>.slice/cri-containerd-<id>.scope
# Guaranteed pods sit directly under kubepods.slice. Each path is recorded with
# its node, because pins are per node and each node's Job gets only its own.
CGROUPS=()
CG_NODES=()
if [[ "$ACTION" == install && -n "$AGENT_SELECTOR$AGENT_PODS" ]]; then
  JP='{.metadata.namespace}/{.metadata.name} {.spec.nodeName} {.metadata.uid} {.status.qosClass}{range .status.containerStatuses[*]} {.name}={.containerID}{end}{"\n"}'
  if [[ -n "$AGENT_PODS" ]]; then
    PODS=""
    for p in $AGENT_PODS; do
      PODS="$PODS$("${K[@]}" -n "${AGENT_NAMESPACE:-default}" get pod "$p" -o jsonpath="$JP")"$'\n'
    done
  else
    if [[ -n "$AGENT_NAMESPACE" ]]; then NS_ARGS="-n $AGENT_NAMESPACE"; else NS_ARGS="-A"; fi
    # shellcheck disable=SC2086
    PODS=$("${K[@]}" get pods $NS_ARGS -l "$AGENT_SELECTOR" --field-selector=status.phase=Running \
      -o jsonpath="{range .items[*]}$JP{end}")
    [[ -n "$PODS" ]] || warn "no running pods match '$AGENT_SELECTOR'${AGENT_NAMESPACE:+ in $AGENT_NAMESPACE}"
  fi
  while read -r pod node uid qos ids; do
    [[ -n "$pod" ]] || continue
    u=${uid//-/_}
    q=$(echo "$qos" | tr 'A-Z' 'a-z')
    if [[ "$q" == guaranteed ]]; then
      slice="kubepods.slice/kubepods-pod${u}.slice"
    else
      slice="kubepods.slice/kubepods-${q}.slice/kubepods-${q}-pod${u}.slice"
    fi
    [[ -n "$ids" ]] || { warn "skip $pod: no started containers"; continue; }
    for pair in $ids; do
      cname=${pair%%=*}
      cid=${pair#*=}
      if [[ -n "$AGENT_CONTAINER" && "$cname" != "$AGENT_CONTAINER" ]] ||
         [[ " $SKIP_CONTAINERS " == *" $cname "* ]]; then
        log "skip $pod container $cname (not an agent container)"
        continue
      fi
      case "$cid" in
        containerd://*)
          CGROUPS+=("/sys/fs/cgroup/$slice/cri-containerd-${cid#containerd://}.scope")
          CG_NODES+=("$node")
          log "agent $pod/$cname on $node -> container ${cid#containerd://}" ;;
        *) warn "skip $pod: runtime of $cid is not containerd; pass it as AGENT_CGROUPS=<node>=<path>" ;;
      esac
    done
  done <<< "$PODS"
fi
if [[ "$ACTION" == install ]]; then
  for c in $AGENT_CGROUPS; do
    [[ "$c" == *=/* ]] || die "AGENT_CGROUPS entries must be <node>=<path>: $c"
    CG_NODES+=("${c%%=*}")
    CGROUPS+=("${c#*=}")
  done
  [[ ${#CGROUPS[@]} -gt 0 ]] || die "no agent containers found; nothing to protect"
fi

# nodes to run a loader Job on
NODE_LIST=""
if [[ "$ACTION" == install ]]; then
  NODE_LIST=$(printf '%s\n' "${CG_NODES[@]}" | sort -u | tr '\n' ' ')
elif [[ -n "$TARGET_NODES" ]]; then
  NODE_LIST=$TARGET_NODES
else
  NODE_LIST=$("${K[@]}" get nodes -l "$INSTALLED_LABEL=installed" -o jsonpath='{.items[*].metadata.name}')
  if [[ -z "$NODE_LIST" ]]; then
    NODE_LIST=$("${K[@]}" get nodes -l kubernetes.io/os=linux,kubernetes.io/arch=amd64 -o jsonpath='{.items[*].metadata.name}')
    log "No node is labelled $INSTALLED_LABEL=installed; acting on every Linux amd64 node"
  fi
fi
[[ -n "${NODE_LIST// /}" ]] || die "no nodes to act on"

DNS_IP=""
if [[ "$ACTION" == install && "$ALLOW_DNS" == 1 ]]; then
  DNS_IP=$("${K[@]}" -n kube-system get svc kube-dns -o jsonpath='{.spec.clusterIP}' 2>/dev/null || true)
  if [[ -n "$DNS_IP" ]]; then
    log "Cluster DNS resolver: $DNS_IP"
  else
    warn "kube-dns service not found; without --dns no name can be learned, so agents reach only --allow entries in block mode"
  fi
fi

if [[ -z "$PULL_SECRET" ]]; then
  PULL_SECRET=$("${K[@]}" -n "$NS" get secrets --field-selector type=kubernetes.io/dockerconfigjson \
    -o jsonpath='{.items[0].metadata.name}' 2>/dev/null || true)
  [[ -n "$PULL_SECRET" ]] && log "Using image pull secret $PULL_SECRET found in $NS"
fi

# ------------------------------------------------------------ render manifests

ARGS_FILE=$(mktemp)
SECRETS_FILE=$(mktemp)
trap 'rm -f "$ARGS_FILE" "$SECRETS_FILE" ${TMP_KUBECONFIG:+"$TMP_KUBECONFIG"}' EXIT
if [[ -n "$PULL_SECRET" ]]; then
  printf 'imagePullSecrets: [{ name: %s }]\n' "$PULL_SECRET" > "$SECRETS_FILE"
fi

arg() { printf '            - "%s"\n' "$1" >> "$ARGS_FILE"; }

# loader arguments for one node: the action, then (install) policy + its cgroups
node_args() {
  local node=$1 i
  : > "$ARGS_FILE"
  arg "$ACTION"
  [[ "$ACTION" == install ]] || return 0
  arg --mode; arg "$SENSOR_MODE"
  for ((i = 0; i < ${#CGROUPS[@]}; i++)); do
    [[ "${CG_NODES[$i]}" == "$node" ]] && { arg --cgroup; arg "${CGROUPS[$i]}"; }
  done
  [[ -n "$DNS_IP" ]] && { arg --dns; arg "$DNS_IP"; }
  for r in $ALLOW_RULES; do arg --allow; arg "$r"; done
  for ip in $ALLOW_IPS; do arg --allow; arg "any,$ip,0"; done
  for t in $DENY_TOOLS; do arg --deny; arg "$t"; done
  [[ "$NO_DEFAULT_DENYLIST" == 1 ]] && arg --no-default-denylist
  set -f    # keep '*.example.com' literal
  for f in $ALLOW_FQDNS; do arg --allow-fqdn; arg "$f"; done
  set +f
  arg --fqdn-min-ttl; arg "$FQDN_MIN_TTL"
  return 0
}

render_base() {
  awk -v secrets="$SECRETS_FILE" '
    /^# __PULL_SECRETS__$/ { while ((getline l < secrets) > 0) print l; next }
    { print }' "$BASE_MANIFEST"
}

# render_job NAME NODE (uses ARGS_FILE from node_args)
render_job() {
  sed -e "s|JOB_NAME|$1|" -e "s|NODE_NAME|$2|" -e "s|ACTION_LABEL|$ACTION|g" \
      -e "s|IMAGE_PLACEHOLDER|$IMAGE|" "$JOB_MANIFEST" |
  awk -v args="$ARGS_FILE" '/^ *# __SENSOR_ARGS__$/ { while ((getline l < args) > 0) print l; next } { print }'
}

render_events() { sed "s|IMAGE_PLACEHOLDER|$IMAGE|" "$EVENTS_MANIFEST"; }

# Job names: ag-<action>-<node, last 36 chars>-<time>; at most 63 characters
STAMP=$(date +%s)
job_name() {
  local n
  n=$(echo "$1" | tr 'A-Z' 'a-z' | rev | cut -c1-36 | rev)
  echo "ag-$ACTION-$n-$STAMP"
}

if [[ "$DRY_RUN" == 1 ]]; then
  render_base
  for node in $NODE_LIST; do
    node_args "$node"
    echo "---"
    render_job "$(job_name "$node")" "$node"
  done
  if [[ "$ACTION" == install && "$EVENTS" == 1 ]]; then
    echo "---"
    render_events
  fi
  exit 0
fi

# -------------------------------------------------------------------- run Jobs

if "${K[@]}" -n "$NS" get ds rogueguard >/dev/null 2>&1; then
  warn "a resident sensor DaemonSet (rogueguard) from the earlier design is running in $NS."
  warn "running both doubles enforcement; remove it with: kubectl -n $NS delete ds rogueguard"
fi

log "$ACTION on: $NODE_LIST"
render_base | "${K[@]}" apply -f - >&2
JOBS=()
for node in $NODE_LIST; do
  node_args "$node"
  name=$(job_name "$node")
  render_job "$name" "$node" | "${K[@]}" apply -f - >&2
  JOBS+=("$name=$node")
done

FAILED=0
for jn in "${JOBS[@]}"; do
  name=${jn%%=*}
  node=${jn#*=}
  ok=0
  stuck=""
  for ((t = 0; t < 90; t++)); do       # up to 180 s
    st=$("${K[@]}" -n "$NS" get job "$name" -o jsonpath='{.status.succeeded}/{.status.failed}' 2>/dev/null || true)
    [[ "${st%%/*}" == 1 ]] && { ok=1; break; }
    [[ -n "${st#*/}" && "${st#*/}" != 0 ]] && break
    # a pod that can never start would otherwise keep this loop waiting
    why=$("${K[@]}" -n "$NS" get pods -l job-name="$name" \
      -o jsonpath='{.items[0].status.containerStatuses[0].state.waiting.reason}' 2>/dev/null || true)
    case "$why" in
      ImagePullBackOff|InvalidImageName|CreateContainerConfigError|CreateContainerError)
        stuck=$why; break ;;
    esac
    sleep 2
  done
  [[ $ok == 1 ]] || FAILED=$((FAILED + 1))
  if [[ $ok != 1 && -n "$stuck" ]]; then
    msg=$("${K[@]}" -n "$NS" get events --field-selector involvedObject.kind=Pod,type=Warning \
      -o jsonpath='{range .items[*]}{.involvedObject.name} {.message}{"\n"}{end}' 2>/dev/null |
      grep "^$name" | sort -s -k2,2 -t' ' | awk '/[Ff]ailed to pull/ { p = $0 } { l = $0 } END { print (p != "" ? p : l) }' |
      cut -d' ' -f2- || true)
    warn "$node: the loader pod cannot start ($stuck): ${msg:0:300}"
    [[ "$stuck" == ImagePullBackOff ]] &&
      warn "  the node cannot pull $IMAGE. Check the tag exists and that the node can authenticate to the registry: an image pull secret in $NS (deleting the namespace deletes it), see DEPLOY.md 'Pull-secret workaround'."
    "${K[@]}" -n "$NS" delete job "$name" --wait=false >/dev/null 2>&1 || true
  fi
  echo "" >&2
  log "$node: $([[ $ok == 1 ]] && echo done || echo FAILED)"
  "${K[@]}" -n "$NS" logs "job/$name" 2>/dev/null |
    grep -v -E '^[0-9]+: |^; ' | sed 's/^/   /' >&2 || true
  if [[ $ok == 1 && "$ACTION" == install ]]; then
    "${K[@]}" label node "$node" "$INSTALLED_LABEL=installed" --overwrite >/dev/null
  elif [[ $ok == 1 && "$ACTION" == uninstall ]]; then
    "${K[@]}" label node "$node" "$INSTALLED_LABEL-" >/dev/null 2>&1 || true
  fi
done
echo "" >&2

if [[ "$ACTION" == install && "$EVENTS" == 1 ]]; then
  if "${K[@]}" -n "$NS" get ds rogueguard-events >/dev/null 2>&1; then
    render_events | "${K[@]}" apply -f - >&2
    # re-mount the events directory, which a reinstall may have recreated
    "${K[@]}" -n "$NS" rollout restart ds/rogueguard-events >&2
  else
    render_events | "${K[@]}" apply -f - >&2
  fi
  "${K[@]}" -n "$NS" rollout status ds/rogueguard-events --timeout=120s >&2 ||
    warn "events reader not ready yet; enforcement does not depend on it"
fi
if [[ "$ACTION" == uninstall ]]; then
  "${K[@]}" -n "$NS" delete ds rogueguard-events --ignore-not-found >&2
  [[ $FAILED == 0 ]] && log "Uninstalled. To remove the namespace too: kubectl delete namespace $NS"
fi

[[ $FAILED == 0 ]] || die "$FAILED node(s) failed; see the log above and 'kubectl -n $NS describe job'"
case "$ACTION" in
  install)
    log "Installed in $SENSOR_MODE mode on: $NODE_LIST"
    log "Enforcement is pinned in each node's kernel; no privileged pod keeps running."
    [[ "$EVENTS" == 1 ]] && log "Events: kubectl -n $NS logs -l app=rogueguard-events -f --prefix"
    log "Re-run this script after agent pods are recreated or a node reboots." ;;
  status) log "Status done." ;;
esac
