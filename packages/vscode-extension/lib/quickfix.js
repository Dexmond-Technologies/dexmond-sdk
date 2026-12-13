'use strict';

function buildRlsQuickFixPatch(sqlText, diagnostic) {
  const code = String(diagnostic?.code || '').toUpperCase();
  const message = String(diagnostic?.message || '');
  const lines = String(sqlText || '').split('\n');
  const lineIdx = Math.max(0, Math.min(Number(diagnostic?.range?.start?.line || 0), Math.max(0, lines.length - 1)));
  const targetLine = lines[lineIdx] || '';

  if (code.includes('PERMISSIVE') || code.includes('USING_TRUE') || /using\s*\(\s*true\s*\)/i.test(targetLine)) {
    const replaced = targetLine
      .replace(/USING\s*\(\s*true\s*\)/gi, 'USING (auth.uid() = user_id)')
      .replace(/WITH\s+CHECK\s*\(\s*true\s*\)/gi, 'WITH CHECK (auth.uid() = user_id)');
    if (replaced !== targetLine) {
      return {
        title: 'Dexmond RLSGuard: Replace permissive USING(true) with auth.uid() = user_id',
        kind: 'replace_line',
        line: lineIdx,
        newText: replaced,
      };
    }
  }

  if (code.includes('RLS') || /row\s+level\s+security/i.test(message)) {
    const tblMatch = targetLine.match(/CREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?([a-zA-Z0-9_."]+)/i)
      || message.match(/:\s*([a-zA-Z0-9_."]+)/);
    const rawTbl = (tblMatch ? tblMatch[1] : 'public.your_table').replace(/"/g, '');
    const qualified = rawTbl.includes('.') ? rawTbl : `public.${rawTbl}`;
    const shortName = qualified.split('.').pop();
    const snippet = [
      '',
      `-- Dexmond RLSGuard Auto-Fix for ${qualified}`,
      `ALTER TABLE ${qualified} ENABLE ROW LEVEL SECURITY;`,
      `ALTER TABLE ${qualified} FORCE ROW LEVEL SECURITY;`,
      `CREATE POLICY "${shortName}_owner_isolation"`,
      `  ON ${qualified}`,
      `  FOR ALL`,
      `  TO authenticated`,
      `  USING (auth.uid() = user_id)`,
      `  WITH CHECK (auth.uid() = user_id);`,
      '',
    ].join('\n');
    return {
      title: `Dexmond RLSGuard: Enable & Force RLS + owner policy on ${qualified}`,
      kind: 'append_eof',
      newText: snippet,
    };
  }

  return null;
}

const CLOUDCUT_LINE_FIXES = [
  {
    matchCode: 'RDS_PUBLICLY_ACCESSIBLE',
    re: /\bpublicly_accessible\s*=\s*true\b/,
    replace: 'publicly_accessible = false',
    title: 'Dexmond CloudCut: Set publicly_accessible = false',
  },
  {
    matchCode: 'PUBLIC_IP_EXPOSURE',
    re: /\bassociate_public_ip_address\s*=\s*true\b/,
    replace: 'associate_public_ip_address = false',
    title: 'Dexmond CloudCut: Set associate_public_ip_address = false',
  },
  {
    matchCode: 'PUBLIC_S3_BUCKET_EXPOSURE',
    re: /\bblock_public_acls\s*=\s*false\b/,
    replace: 'block_public_acls = true',
    title: 'Dexmond CloudCut: Enable block_public_acls = true',
  },
  {
    matchCode: 'AZURE_PUBLIC_STORAGE_EXPOSURE',
    re: /\ballow_nested_items_to_be_public\s*=\s*true\b/,
    replace: 'allow_nested_items_to_be_public = false',
    title: 'Dexmond CloudCut: Set allow_nested_items_to_be_public = false',
  },
  {
    matchCode: 'AZURE_PUBLIC_STORAGE_EXPOSURE',
    re: /\ballow_blob_public_access\s*=\s*true\b/,
    replace: 'allow_blob_public_access = false',
    title: 'Dexmond CloudCut: Set allow_blob_public_access = false',
  },
  {
    matchCode: 'AZURE_PUBLIC_DATABASE_EXPOSURE',
    re: /\bpublic_network_access_enabled\s*=\s*true\b/,
    replace: 'public_network_access_enabled = false',
    title: 'Dexmond CloudCut: Set public_network_access_enabled = false',
  },
  {
    matchCode: 'GCP_PUBLIC_CLOUDSQL_INSTANCE',
    re: /\bipv4_enabled\s*=\s*true\b/,
    replace: 'ipv4_enabled = false',
    title: 'Dexmond CloudCut: Set ipv4_enabled = false',
  },
  {
    matchCode: 'PRIVILEGED_CONTAINER_ESCAPE',
    re: /\bprivileged:\s*true\b/,
    replace: 'privileged: false',
    title: 'Dexmond CloudCut: Set privileged: false',
  },
  {
    matchCode: 'HOST_NAMESPACE_ESCAPE',
    re: /\b(hostNetwork|hostPID):\s*true\b/,
    replace: '$1: false',
    title: 'Dexmond CloudCut: Disable hostNetwork/hostPID',
  },
  {
    matchCode: 'PUBLIC_K8S_SERVICE',
    re: /\btype:\s*["']?(?:LoadBalancer|NodePort)["']?/,
    replace: 'type: ClusterIP',
    title: 'Dexmond CloudCut: Change Service type to ClusterIP',
  },
];

function buildCloudCutQuickFixPatch(docText, diagnostic) {
  const code = String(diagnostic?.code || '').toUpperCase();
  if (!code.startsWith('DEXMOND_CLOUDCUT_')) return null;

  const lines = String(docText || '').split('\n');
  const lineIdx = Math.max(0, Math.min(Number(diagnostic?.range?.start?.line || 0), Math.max(0, lines.length - 1)));
  const targetLine = lines[lineIdx] || '';

  for (const rule of CLOUDCUT_LINE_FIXES) {
    if (code.includes(rule.matchCode) && rule.re.test(targetLine)) {
      const replaced = targetLine.replace(rule.re, rule.replace);
      if (replaced !== targetLine) {
        return {
          title: rule.title,
          kind: 'replace_line',
          line: lineIdx,
          newText: replaced,
        };
      }
    }
  }

  if (code.includes('AUTOMOUNTED_SERVICE_ACCOUNT_TOKEN')) {
    const indent = (targetLine.match(/^(\s*)/) || ['', ''])[1];
    return {
      title: 'Dexmond CloudCut: Disable automountServiceAccountToken',
      kind: 'replace_line',
      line: lineIdx,
      newText: `${targetLine}\n${indent}automountServiceAccountToken: false`,
    };
  }

  return null;
}

function buildQuickFixPatch(docText, diagnostic, languageId = '') {
  const code = String(diagnostic?.code || '').toUpperCase();
  if (code.startsWith('DEXMOND_CLOUDCUT_')) {
    return buildCloudCutQuickFixPatch(docText, diagnostic);
  }
  if (languageId === 'sql' || code.startsWith('DEXMOND_SQL_') || /row\s+level\s+security/i.test(String(diagnostic?.message || ''))) {
    return buildRlsQuickFixPatch(docText, diagnostic);
  }
  return null;
}

module.exports = {
  buildRlsQuickFixPatch,
  buildCloudCutQuickFixPatch,
  buildQuickFixPatch,
};
