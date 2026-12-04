# Dexmond Security Gate — Reusable GitHub Action

Runs **Dexmond Shield Batch DLP** (`shield.dlp_batch`) and **Agent SQL-Alpha** (`sqlalpha.audit`) on every pull request using a scoped `dx_live_...` key (`shield.*,sqlalpha.*`).

```yaml
- name: Dexmond Zero-Trust Security Gate
  uses: Dexmond-Technologies/DEXMONDWEBSiTE/actions/dexmond-gate@main
  with:
    api_key: ${{ secrets.DEXMOND_API_KEY }}
    scan_paths: 'src,sql'
    fail_on_findings: 'true'
```
