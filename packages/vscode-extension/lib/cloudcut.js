'use strict';

const MAX_CLOUDCUT_BYTES = 256 * 1024;
const YAML_ANCHOR_RE = /(?:^|\s)[&*][a-zA-Z0-9_-]{1,64}(?:\s|$)/m;

function offsetToLine(text, offset) {
  let line = 0;
  const max = Math.min(Math.max(0, offset), text.length);
  for (let i = 0; i < max; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function isKubernetesYaml(text) {
  return /^apiVersion:/m.test(text) && /^kind:/m.test(text);
}

function extractTerraformBlocks(hclText) {
  const blocks = [];
  const headerRe = /\bresource\s+"([a-zA-Z0-9_]+)"\s+"([a-zA-Z0-9_-]+)"\s*\{/g;
  let m;
  while ((m = headerRe.exec(hclText)) !== null) {
    const type = m[1];
    const name = m[2];
    const headerStart = m.index;
    const bodyStart = headerRe.lastIndex;
    let depth = 1;
    let i = bodyStart;
    let inStr = false;
    let esc = false;
    while (i < hclText.length && depth > 0) {
      const ch = hclText[i];
      if (inStr) {
        if (esc) esc = false;
        else if (ch === '\\') esc = true;
        else if (ch === '"') inStr = false;
      } else {
        if (ch === '"') inStr = true;
        else if (ch === '{') depth += 1;
        else if (ch === '}') depth -= 1;
      }
      i += 1;
    }
    const body = hclText.slice(bodyStart, Math.max(bodyStart, i - 1));
    blocks.push({
      type,
      name,
      body,
      startOffset: headerStart,
      bodyStartOffset: bodyStart,
      line: offsetToLine(hclText, headerStart),
    });
    headerRe.lastIndex = i;
  }
  return blocks;
}

function findPatternLineInSlice(fullText, baseOffset, sliceText, pattern, fallbackLine) {
  if (!pattern) return fallbackLine;
  const m = pattern.exec(sliceText);
  if (!m) return fallbackLine;
  return offsetToLine(fullText, baseOffset + m.index);
}

function compileIacGraph({ terraformHcl = '', kubernetesYaml = '' }) {
  const nodes = new Map();
  const edges = [];
  const edgeKeys = new Set();

  function addNode(id, type = 'asset', flags = {}) {
    const prev = nodes.get(id);
    if (prev) {
      prev.entry_point = prev.entry_point || Boolean(flags.entry_point);
      prev.crown_jewel = prev.crown_jewel || Boolean(flags.crown_jewel);
      return;
    }
    nodes.set(id, {
      id,
      type,
      entry_point: Boolean(flags.entry_point),
      crown_jewel: Boolean(flags.crown_jewel),
    });
  }

  function addEdge({ from, to, relation, risk = 5, remediation_cost = 1, control, line = 0, cwe = 'CWE-284' }) {
    const key = `${from}|${to}|${relation}`;
    if (edgeKeys.has(key)) return;
    edgeKeys.add(key);
    edges.push({
      id: `iac_e_${edges.length + 1}`,
      from,
      to,
      relation,
      risk,
      remediation_cost,
      remediable: true,
      control,
      line,
      cwe,
    });
  }

  if (terraformHcl.trim()) {
    for (const blk of extractTerraformBlocks(terraformHcl)) {
      const { type, name, body, bodyStartOffset, line } = blk;
      const resId = `tf:${type}.${name}`;

      if (type === 'aws_security_group' || type === 'aws_security_group_rule') {
        const sgNode = `aws:sg:${name}`;
        addNode(sgNode, 'network_sg');
        const worldRe = /["'](?:0\.0\.0\.0\/0|::\/0)["']/;
        const isIngress = type === 'aws_security_group'
          ? /\bingress\s*\{/.test(body)
          : /\btype\s*=\s*["']ingress["']/.test(body);
        if (worldRe.test(body) && isIngress) {
          const sens = /\b(?:from_port|to_port)\s*=\s*(?:0|22|3389|5432|3306|6379|2375)\b/.test(body);
          addNode('internet', 'external', { entry_point: true });
          addEdge({
            from: 'internet',
            to: sgNode,
            relation: sens ? 'world_open_sensitive_port' : 'world_open_ingress',
            risk: sens ? 9.5 : 5.5,
            remediation_cost: 1,
            control: `Restrict 0.0.0.0/0 ingress CIDR on ${type}.${name}`,
            line: findPatternLineInSlice(terraformHcl, bodyStartOffset, body, worldRe, line),
            cwe: 'CWE-284',
          });
        }
      } else if (type === 'aws_instance' || type === 'aws_launch_template') {
        const instNode = `aws:compute:${name}`;
        addNode(instNode, 'compute');
        const pubIpRe = /\bassociate_public_ip_address\s*=\s*true\b/;
        if (pubIpRe.test(body)) {
          addNode('internet', 'external', { entry_point: true });
          addEdge({
            from: 'internet',
            to: instNode,
            relation: 'public_ip_exposure',
            risk: 7.5,
            remediation_cost: 2,
            control: `Disable associate_public_ip_address on ${type}.${name}`,
            line: findPatternLineInSlice(terraformHcl, bodyStartOffset, body, pubIpRe, line),
          });
        }
        for (const rm of body.matchAll(/aws_security_group\.([a-zA-Z0-9_-]+)\.id/g)) {
          const sgNode = `aws:sg:${rm[1]}`;
          addNode(sgNode, 'network_sg');
          addEdge({
            from: sgNode,
            to: instNode,
            relation: 'sg_allows_traffic_to_compute',
            risk: 6.5,
            remediation_cost: 2,
            control: `Tighten security group attachment ${rm[1]} -> ${name}`,
            line: offsetToLine(terraformHcl, bodyStartOffset + (rm.index || 0)),
          });
        }
        for (const rm of body.matchAll(/aws_iam_(?:instance_profile|role)\.([a-zA-Z0-9_-]+)\./g)) {
          const roleNode = `aws:iam_role:${rm[1]}`;
          addNode(roleNode, 'iam_role');
          const imds2 = /\bhttp_tokens\s*=\s*["']required["']/.test(body);
          addEdge({
            from: instNode,
            to: roleNode,
            relation: imds2 ? 'assumes_instance_role' : 'imds_v1_credential_theft',
            risk: imds2 ? 4.5 : 9.0,
            remediation_cost: imds2 ? 3 : 1,
            control: imds2
              ? `Reduce permissions on IAM role ${rm[1]}`
              : `Enforce metadata_options { http_tokens = "required" } on ${type}.${name}`,
            line: offsetToLine(terraformHcl, bodyStartOffset + (rm.index || 0)),
            cwe: imds2 ? 'CWE-269' : 'CWE-918',
          });
        }
      } else if (['aws_iam_role', 'aws_iam_policy', 'aws_iam_role_policy', 'aws_iam_role_policy_attachment'].includes(type)) {
        const roleMatch = body.match(/aws_iam_role\.([a-zA-Z0-9_-]+)\./);
        const roleNode = `aws:iam_role:${roleMatch ? roleMatch[1] : name}`;
        addNode(roleNode, 'iam_role');
        const adminRe = /AdministratorAccess/i;
        const starActionRe = /"Action"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])/;
        const starResRe = /"Resource"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])/;
        const svcStarRe = /"Action"\s*:\s*(?:"(?:iam|s3|rds|secretsmanager):\*"|\[\s*"(?:iam|s3|rds|secretsmanager):\*"\s*\])/;
        const wildcard = adminRe.test(body) || (starActionRe.test(body) && starResRe.test(body)) || svcStarRe.test(body);
        if (wildcard) {
          addNode('aws:crown_jewel_account_data', 'crown_jewel', { crown_jewel: true });
          const pat = adminRe.test(body) ? adminRe : (svcStarRe.test(body) ? svcStarRe : starActionRe);
          addEdge({
            from: roleNode,
            to: 'aws:crown_jewel_account_data',
            relation: 'wildcard_iam_privilege_escalation',
            risk: 10,
            remediation_cost: 2,
            control: `Replace wildcard IAM actions/resources on ${resId} with least-privilege ARNs`,
            line: findPatternLineInSlice(terraformHcl, bodyStartOffset, body, pat, line),
            cwe: 'CWE-269',
          });
        }
      } else if (type === 'aws_db_instance' || type === 'aws_rds_cluster') {
        const dbNode = `aws:rds:${name}`;
        addNode(dbNode, 'database', { crown_jewel: true });
        const pubRe = /\bpublicly_accessible\s*=\s*true\b/;
        if (pubRe.test(body)) {
          addNode('internet', 'external', { entry_point: true });
          addEdge({
            from: 'internet',
            to: dbNode,
            relation: 'rds_publicly_accessible',
            risk: 10,
            remediation_cost: 1,
            control: `Set publicly_accessible = false on ${type}.${name}`,
            line: findPatternLineInSlice(terraformHcl, bodyStartOffset, body, pubRe, line),
            cwe: 'CWE-284',
          });
        }
        for (const rm of body.matchAll(/aws_security_group\.([a-zA-Z0-9_-]+)\.id/g)) {
          const sgNode = `aws:sg:${rm[1]}`;
          addNode(sgNode, 'network_sg');
          addEdge({
            from: sgNode,
            to: dbNode,
            relation: 'sg_allows_db_port',
            risk: 8.5,
            remediation_cost: 1,
            control: `Remove public SG ${rm[1]} from database ${name}`,
            line: offsetToLine(terraformHcl, bodyStartOffset + (rm.index || 0)),
          });
        }
      } else if (type === 'aws_s3_bucket' || type === 'aws_s3_bucket_public_access_block') {
        const bRef = body.match(/aws_s3_bucket\.([a-zA-Z0-9_-]+)\.id/);
        const s3Node = `aws:s3:${bRef ? bRef[1] : name}`;
        addNode(s3Node, 'storage', { crown_jewel: true });
        const aclRe = /\bacl\s*=\s*["']public-read(?:-write)?["']/;
        const pabRe = /\bblock_public_acls\s*=\s*false\b/;
        if (aclRe.test(body) || pabRe.test(body)) {
          addNode('internet', 'external', { entry_point: true });
          addEdge({
            from: 'internet',
            to: s3Node,
            relation: 'public_s3_bucket_exposure',
            risk: 9.5,
            remediation_cost: 1,
            control: `Enable S3 Block Public Access on ${s3Node}`,
            line: findPatternLineInSlice(terraformHcl, bodyStartOffset, body, aclRe.test(body) ? aclRe : pabRe, line),
            cwe: 'CWE-732',
          });
        }
      } else if (type === 'azurerm_storage_account') {
        const stNode = `azure:storage:${name}`;
        addNode(stNode, 'storage', { crown_jewel: true });
        const pubRe = /\b(?:allow_nested_items_to_be_public|allow_blob_public_access)\s*=\s*true\b/;
        if (pubRe.test(body)) {
          addNode('internet', 'external', { entry_point: true });
          addEdge({
            from: 'internet',
            to: stNode,
            relation: 'azure_public_storage_exposure',
            risk: 9.5,
            remediation_cost: 1,
            control: `Set allow_nested_items_to_be_public = false on ${type}.${name}`,
            line: findPatternLineInSlice(terraformHcl, bodyStartOffset, body, pubRe, line),
            cwe: 'CWE-732',
          });
        }
      } else if (['azurerm_mssql_server', 'azurerm_postgresql_flexible_server', 'azurerm_mssql_firewall_rule'].includes(type)) {
        const dbNode = `azure:db:${name}`;
        addNode(dbNode, 'database', { crown_jewel: true });
        const pubNetRe = /\bpublic_network_access_enabled\s*=\s*true\b/;
        const fwRe = /\bstart_ip_address\s*=\s*["']0\.0\.0\.0["']/;
        const openFw = fwRe.test(body) && /\bend_ip_address\s*=\s*["'](?:255\.255\.255\.255|0\.0\.0\.0)["']/.test(body);
        if (pubNetRe.test(body) || openFw) {
          addNode('internet', 'external', { entry_point: true });
          addEdge({
            from: 'internet',
            to: dbNode,
            relation: 'azure_public_database_exposure',
            risk: 10,
            remediation_cost: 1,
            control: `Disable public_network_access_enabled on ${type}.${name}`,
            line: findPatternLineInSlice(terraformHcl, bodyStartOffset, body, pubNetRe.test(body) ? pubNetRe : fwRe, line),
          });
        }
      } else if (type === 'azurerm_role_assignment') {
        const roleRe = /\brole_definition_name\s*=\s*["'](?:Owner|Contributor|User Access Administrator)["']/i;
        if (roleRe.test(body)) {
          const pNode = `azure:principal:${name}`;
          addNode(pNode, 'iam_role', { entry_point: true });
          addNode('azure:crown_jewel_subscription', 'crown_jewel', { crown_jewel: true });
          addEdge({
            from: pNode,
            to: 'azure:crown_jewel_subscription',
            relation: 'azure_privileged_rbac_assignment',
            risk: 9.5,
            remediation_cost: 2,
            control: `Replace Owner/Contributor role on ${type}.${name} with least-privilege scoped role`,
            line: findPatternLineInSlice(terraformHcl, bodyStartOffset, body, roleRe, line),
            cwe: 'CWE-269',
          });
        }
      } else if (type === 'google_storage_bucket_iam_binding' || type === 'google_storage_bucket_iam_member') {
        const bm = body.match(/\bbucket\s*=\s*(?:google_storage_bucket\.([a-zA-Z0-9_-]+)\.name|["']([a-zA-Z0-9_.-]+)["'])/);
        const bName = bm ? (bm[1] || bm[2]) : name;
        const gcsNode = `gcp:gcs:${bName}`;
        addNode(gcsNode, 'storage', { crown_jewel: true });
        const allRe = /["'](?:allUsers|allAuthenticatedUsers)["']/;
        if (allRe.test(body)) {
          addNode('internet', 'external', { entry_point: true });
          addEdge({
            from: 'internet',
            to: gcsNode,
            relation: 'gcp_public_gcs_bucket',
            risk: 9.5,
            remediation_cost: 1,
            control: `Remove allUsers/allAuthenticatedUsers from ${type}.${name} on bucket ${bName}`,
            line: findPatternLineInSlice(terraformHcl, bodyStartOffset, body, allRe, line),
            cwe: 'CWE-732',
          });
        }
      } else if (type === 'google_sql_database_instance') {
        const sqlNode = `gcp:cloudsql:${name}`;
        addNode(sqlNode, 'database', { crown_jewel: true });
        const ipv4Re = /\bipv4_enabled\s*=\s*true\b/;
        const cidrRe = /["']0\.0\.0\.0\/0["']/;
        if (ipv4Re.test(body) && cidrRe.test(body)) {
          addNode('internet', 'external', { entry_point: true });
          addEdge({
            from: 'internet',
            to: sqlNode,
            relation: 'gcp_public_cloudsql_instance',
            risk: 10,
            remediation_cost: 1,
            control: `Disable ipv4_enabled or remove 0.0.0.0/0 authorized_networks on ${type}.${name}`,
            line: findPatternLineInSlice(terraformHcl, bodyStartOffset, body, ipv4Re, line),
          });
        }
      } else if (type === 'google_project_iam_member' || type === 'google_project_iam_binding') {
        const roleRe = /\brole\s*=\s*["']roles\/(?:owner|editor|iam\.securityAdmin)["']/i;
        if (roleRe.test(body)) {
          const isPub = /["'](?:allUsers|allAuthenticatedUsers)["']/.test(body);
          const src = isPub ? 'internet' : `gcp:principal:${name}`;
          addNode(src, isPub ? 'external' : 'iam_role', { entry_point: true });
          addNode('gcp:crown_jewel_project', 'crown_jewel', { crown_jewel: true });
          addEdge({
            from: src,
            to: 'gcp:crown_jewel_project',
            relation: 'gcp_privileged_iam_binding',
            risk: 10,
            remediation_cost: 1,
            control: `Replace primitive roles/owner or roles/editor on ${type}.${name} with least-privilege IAM role`,
            line: findPatternLineInSlice(terraformHcl, bodyStartOffset, body, roleRe, line),
            cwe: 'CWE-269',
          });
        }
      }
    }
  }

  if (kubernetesYaml.trim()) {
    if (YAML_ANCHOR_RE.test(kubernetesYaml)) {
      throw new Error('YAML anchors/aliases (&/*) refused for DoS safety.');
    }
    const sepRe = /^---\s*$/gm;
    const docs = [];
    let lastIdx = 0;
    let m;
    while ((m = sepRe.exec(kubernetesYaml)) !== null) {
      docs.push({ text: kubernetesYaml.slice(lastIdx, m.index), offset: lastIdx });
      lastIdx = sepRe.lastIndex;
    }
    docs.push({ text: kubernetesYaml.slice(lastIdx), offset: lastIdx });

    for (const part of docs) {
      const doc = part.text;
      if (!doc.trim()) continue;
      const km = doc.match(/^kind:\s*["']?([A-Za-z0-9]+)["']?/m);
      if (!km) continue;
      const kind = km[1];
      const baseLine = offsetToLine(kubernetesYaml, part.offset + km.index);
      const meta = doc.match(/^metadata:\r?\n((?:[ \t]+.*\r?\n?)*)/m)?.[1] || doc;
      const nm = meta.match(/^[ \t]+name:\s*["']?([a-zA-Z0-9_.-]+)["']?/m);
      const name = nm ? nm[1] : `unnamed_${nodes.size + 1}`;

      if (kind === 'Ingress') {
        const ingNode = `k8s:ingress:${name}`;
        addNode('internet', 'external', { entry_point: true });
        addNode(ingNode, 'k8s_ingress');
        addEdge({
          from: 'internet',
          to: ingNode,
          relation: 'http_ingress_exposed',
          risk: 6.0,
          remediation_cost: 3,
          control: `Enforce WAF/TLS/mTLS on Ingress/${name}`,
          line: baseLine,
        });
        for (const sm of doc.matchAll(/service:\s*\n\s+name:\s*["']?([a-zA-Z0-9_.-]+)["']?/g)) {
          const svcNode = `k8s:workload:${sm[1]}`;
          addNode(svcNode, 'k8s_workload');
          addEdge({
            from: ingNode,
            to: svcNode,
            relation: 'ingress_routes_to_workload',
            risk: 5.5,
            remediation_cost: 2,
            control: `Add NetworkPolicy restricting Ingress/${name} -> ${sm[1]}`,
            line: offsetToLine(kubernetesYaml, part.offset + (sm.index || 0)),
          });
        }
      } else if (kind === 'Service') {
        const svcTypeRe = /^\s*type:\s*["']?(?:LoadBalancer|NodePort)["']?/m;
        if (svcTypeRe.test(doc)) {
          const wlNode = `k8s:workload:${name}`;
          addNode('internet', 'external', { entry_point: true });
          addNode(wlNode, 'k8s_workload');
          addEdge({
            from: 'internet',
            to: wlNode,
            relation: 'public_k8s_service',
            risk: 7.5,
            remediation_cost: 2,
            control: `Change Service/${name} to ClusterIP behind authenticated ingress`,
            line: findPatternLineInSlice(kubernetesYaml, part.offset, doc, svcTypeRe, baseLine),
          });
        }
      } else if (['Deployment', 'Pod', 'DaemonSet', 'StatefulSet'].includes(kind)) {
        const wlNode = `k8s:workload:${name}`;
        addNode(wlNode, 'k8s_workload');
        const privRe = /^\s*privileged:\s*true\b/m;
        const hostNsRe = /^\s*(?:hostNetwork|hostPID):\s*true\b/m;
        const sockRe = /\/var\/run\/docker\.sock\b/;
        const priv = privRe.test(doc);
        const hostNs = hostNsRe.test(doc);
        const sock = sockRe.test(doc);
        if (priv || hostNs || sock) {
          addNode('k8s:node_root', 'crown_jewel', { crown_jewel: true });
          const pat = sock ? sockRe : (priv ? privRe : hostNsRe);
          addEdge({
            from: wlNode,
            to: 'k8s:node_root',
            relation: sock ? 'docker_sock_host_escape' : (priv ? 'privileged_container_escape' : 'host_namespace_escape'),
            risk: 10,
            remediation_cost: 1,
            control: `Drop privileged/hostNetwork/docker.sock on ${kind}/${name} and enforce restricted PSS`,
            line: findPatternLineInSlice(kubernetesYaml, part.offset, doc, pat, baseLine),
            cwe: 'CWE-250',
          });
        }
        const saRe = /^\s*serviceAccountName:\s*["']?([a-zA-Z0-9_.-]+)["']?/m;
        const saM = doc.match(saRe);
        if (saM && !/^\s*automountServiceAccountToken:\s*false\b/m.test(doc)) {
          const saNode = `k8s:sa:${saM[1]}`;
          addNode(saNode, 'k8s_service_account');
          addEdge({
            from: wlNode,
            to: saNode,
            relation: 'automounted_service_account_token',
            risk: 7.0,
            remediation_cost: 1,
            control: `Set automountServiceAccountToken: false on ${kind}/${name}`,
            line: findPatternLineInSlice(kubernetesYaml, part.offset, doc, saRe, baseLine),
            cwe: 'CWE-522',
          });
        }
      } else if (kind === 'ClusterRoleBinding' || kind === 'RoleBinding') {
        const adminRe = /^\s*name:\s*["']?cluster-admin["']?/m;
        const saRef = doc.match(/kind:\s*["']?ServiceAccount["']?[\s\S]{0,160}?name:\s*["']?([a-zA-Z0-9_.-]+)["']?/);
        if (adminRe.test(doc) && saRef) {
          const saNode = `k8s:sa:${saRef[1]}`;
          addNode(saNode, 'k8s_service_account');
          addNode('k8s:cluster_secrets', 'crown_jewel', { crown_jewel: true });
          addEdge({
            from: saNode,
            to: 'k8s:cluster_secrets',
            relation: 'cluster_admin_rbac_binding',
            risk: 10,
            remediation_cost: 1,
            control: `Remove cluster-admin binding ${kind}/${name} from ServiceAccount ${saRef[1]}`,
            line: findPatternLineInSlice(kubernetesYaml, part.offset, doc, adminRe, baseLine),
            cwe: 'CWE-269',
          });
        }
      }
    }
  }

  return { nodes: Array.from(nodes.values()), edges };
}

function solveLocalCloudCut({ terraformHcl = '', kubernetesYaml = '' }) {
  const tfSlice = String(terraformHcl || '').slice(0, MAX_CLOUDCUT_BYTES);
  const k8sSlice = String(kubernetesYaml || '').slice(0, MAX_CLOUDCUT_BYTES);
  const graph = compileIacGraph({ terraformHcl: tfSlice, kubernetesYaml: k8sSlice });
  const entryPoints = graph.nodes.filter((n) => n.entry_point).map((n) => n.id);
  const jewels = new Set(graph.nodes.filter((n) => n.crown_jewel).map((n) => n.id));
  const adj = new Map();
  const edgeById = new Map();
  for (const e of graph.edges) {
    edgeById.set(e.id, e);
    if (!adj.has(e.from)) adj.set(e.from, []);
    adj.get(e.from).push(e);
  }

  // Bounded DFS path enumeration
  const paths = [];
  for (const ep of entryPoints) {
    const stack = [{ node: ep, visited: new Set([ep]), nodes: [ep], edge_ids: [] }];
    while (stack.length && paths.length < 250) {
      const cur = stack.pop();
      if (jewels.has(cur.node) && cur.edge_ids.length > 0) {
        paths.push({ nodes: cur.nodes, edge_ids: cur.edge_ids });
        continue;
      }
      if (cur.edge_ids.length >= 10) continue;
      for (const e of adj.get(cur.node) || []) {
        if (cur.visited.has(e.to)) continue;
        const nv = new Set(cur.visited);
        nv.add(e.to);
        stack.push({
          node: e.to,
          visited: nv,
          nodes: [...cur.nodes, e.to],
          edge_ids: [...cur.edge_ids, e.id],
        });
      }
    }
  }

  // Exact Branch-and-Bound minimum-cost hitting set over attack paths
  let bestIds = null;
  let bestCost = Infinity;
  let explored = 0;

  function bnb(remaining, chosen, cost) {
    explored += 1;
    if (explored > 25000 || cost >= bestCost) return;
    if (remaining.length === 0) {
      bestCost = cost;
      bestIds = [...chosen];
      return;
    }
    remaining.sort((a, b) => a.edge_ids.length - b.edge_ids.length);
    const pivot = remaining[0];
    const candidates = [...pivot.edge_ids].sort((a, b) => {
      const ca = edgeById.get(a).remediation_cost;
      const cb = edgeById.get(b).remediation_cost;
      return ca !== cb ? ca - cb : a.localeCompare(b);
    });
    for (const eid of candidates) {
      const c = edgeById.get(eid).remediation_cost;
      if (cost + c >= bestCost) continue;
      const nextRem = remaining.filter((p) => !p.edge_ids.includes(eid));
      chosen.push(eid);
      bnb(nextRem, chosen, cost + c);
      chosen.pop();
    }
  }

  if (paths.length > 0) {
    bnb([...paths], [], 0);
  } else {
    bestIds = [];
    bestCost = 0;
  }

  // Independent post-fix BFS verification
  const cutSet = new Set(bestIds || []);
  const reachable = new Set();
  const seen = new Set(entryPoints);
  const q = [...entryPoints];
  while (q.length) {
    const u = q.shift();
    if (jewels.has(u)) reachable.add(u);
    for (const e of adj.get(u) || []) {
      if (cutSet.has(e.id) || seen.has(e.to)) continue;
      seen.add(e.to);
      q.push(e.to);
    }
  }

  const fixes = (bestIds || []).map((eid) => {
    const e = edgeById.get(eid);
    return {
      edge_id: e.id,
      from: e.from,
      to: e.to,
      relation: e.relation,
      control: e.control,
      risk: e.risk,
      remediation_cost: e.remediation_cost,
      line: e.line,
      cwe: e.cwe,
      attack_paths_broken: paths.filter((p) => p.edge_ids.includes(eid)).length,
    };
  });

  return {
    mode: 'local_branch_and_bound',
    topology_summary: {
      node_count: graph.nodes.length,
      edge_count: graph.edges.length,
      entry_points: entryPoints,
      crown_jewels: [...jewels],
    },
    attack_paths: { total_found: paths.length, top_paths: paths.slice(0, 25) },
    remediation_plan: {
      fix_count: fixes.length,
      total_remediation_cost: bestCost === Infinity ? 0 : bestCost,
      fixes,
    },
    verification_proof: {
      independent_bfs_executed: true,
      post_fix_reachable_crown_jewels: [...reachable],
      zero_attack_paths_proven: reachable.size === 0,
    },
  };
}

function getLineBounds(text, zeroBasedLine) {
  const lines = String(text || '').split('\n');
  const clamped = Math.max(0, Math.min(zeroBasedLine, Math.max(0, lines.length - 1)));
  const content = lines[clamped] || '';
  return {
    startLine: clamped,
    startCol: 0,
    endLine: clamped,
    endCol: Math.max(1, content.length),
  };
}

function analyzeCloudCutDocument({ ext, text }) {
  const isTf = ext === '.tf';
  const isK8s = (ext === '.yaml' || ext === '.yml') && isKubernetesYaml(text);
  if (!isTf && !isK8s) {
    return { findings: [], report: null };
  }

  const report = solveLocalCloudCut({
    terraformHcl: isTf ? text : '',
    kubernetesYaml: isK8s ? text : '',
  });

  const findings = report.remediation_plan.fixes.map((fix) => {
    const bounds = getLineBounds(text, fix.line || 0);
    const severity = fix.risk >= 9 ? 'critical' : (fix.risk >= 7 ? 'high' : 'medium');
    return {
      engine: 'cloudcut.iac',
      ruleId: `DEXMOND_CLOUDCUT_${String(fix.relation || 'CUT').toUpperCase()}`,
      severity,
      cwe: fix.cwe || 'CWE-284',
      message: `[CloudCut min-cut: breaks ${fix.attack_paths_broken} path(s), cost=${fix.remediation_cost}] ${fix.from} -> ${fix.to} — ${fix.control}`,
      remediation: fix.control,
      cloudcut: {
        edgeId: fix.edge_id,
        from: fix.from,
        to: fix.to,
        relation: fix.relation,
        attackPathsBroken: fix.attack_paths_broken,
        remediationCost: fix.remediation_cost,
        zeroAttackPathsProven: report.verification_proof.zero_attack_paths_proven,
      },
      ...bounds,
    };
  });

  return { findings, report };
}

module.exports = {
  isKubernetesYaml,
  extractTerraformBlocks,
  compileIacGraph,
  solveLocalCloudCut,
  analyzeCloudCutDocument,
};
