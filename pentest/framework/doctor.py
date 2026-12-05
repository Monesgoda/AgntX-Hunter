"""Local, read-only release diagnostics. No scanning, credentials, or internet access."""
from pathlib import Path
import json,sys,shutil,os
from .catalog import FAMILIES
from .layout import resolve_layout
from . import process_runtime
ROOT=Path(__file__).resolve().parents[2]

def _opencode_probe():
    import subprocess,re
    found={}
    names=[process_runtime.opencode_bin()]
    if not os.environ.get('OPENCODE_BIN'):names.append('opencode2')
    names=list(dict.fromkeys(names))
    for name in names:
        exe=shutil.which(name) or (name if Path(name).is_file() else None)
        if not exe: continue
        info={'path':exe,'version':None,'major':None,'config_valid':None}
        try:
            v=subprocess.run([exe,'--version'],capture_output=True,text=True,timeout=20).stdout.strip()
            m=re.search(r'(\d+)\.\d+(?:\.\d+)?',v); info['version']=m.group(0) if m else None; info['major']=int(m.group(1)) if m else None
            r=subprocess.run([exe,'debug','config'],cwd=ROOT,capture_output=True,text=True,timeout=40)
            info['config_valid']=(r.returncode==0)
            if r.returncode: info['config_error']='Native config validation failed; inspect diagnostics locally without sharing credentials.'
        except (OSError,subprocess.SubprocessError): pass
        found[name]=info
    return found

def diagnose():
    checks={}
    from SETUP_V4 import jsonc_load
    c=jsonc_load(ROOT/'opencode.jsonc')
    probe=_opencode_probe()
    resolved_opencode=process_runtime.opencode_bin()
    primary=probe.get(resolved_opencode,{})
    checks['opencode_available']=bool(primary.get('path'))
    checks['opencode_v2']=primary.get('major')==2
    checks['opencode_config_valid']=primary.get('config_valid') is True
    checks['permission_rules_present']=('permission' in c or 'permissions' in c)
    agents_dir,skills_dir,layout=resolve_layout(ROOT)
    checks['default_router']= (c.get('default_agent')=='offsec-v4-operator' or 'FRAMEWORK_RULES.md' in c.get('instructions',[]))
    checks['agents_count']=len(list(agents_dir.glob('offsec-*.md')))>=17
    checks['opencode_discovery_path']=len(list(agents_dir.glob('offsec-*.md')))>=16 and not ((ROOT/'.opencode/agents').is_dir() and (ROOT/'agents').is_dir())
    checks['native_v4_skills']=len(list(skills_dir.glob('*/SKILL.md')))>=14
    checks['family_coverage']=len(FAMILIES)==9 and all((skills_dir/('offsec-family-'+x)/'SKILL.md').exists() for x in FAMILIES)
    checks['original_knowledge']=any((ROOT/'pentest/intelligence_source/playbooks').rglob('SKILL.md'))
    checks['technique_reference_library']=any((ROOT/'legacy/skills-original').rglob('*.md'))
    scope_file=ROOT/'pentest/scope.json'
    checks['scope_config_valid']=scope_file.exists()
    if checks['scope_config_valid']:
        try:
            from .scope import load_scope, scope_engagements
            data=json.loads(scope_file.read_text(encoding='utf8'))
            for eid,e in scope_engagements(data).items():
                if e.get('status') in ('authorized','authorized_limited'):load_scope(scope_file,eid)
        except (ValueError,KeyError,OSError,TypeError):checks['scope_config_valid']=False
    checks['python_supported']=sys.version_info>=(3,10)
    checks['database_code']= (ROOT/'pentest/framework/store.py').exists()
    tools={k:bool(shutil.which(k)) for k in ['subfinder','httpx','katana','waybackurls','uro','gf','nmap']}
    tools['opencode']=bool(shutil.which(resolved_opencode) or Path(resolved_opencode).is_file())
    tools['opencode_bin']=resolved_opencode
    return {'ok':all(checks.values()),'checks':checks,'optional_tools':tools,'external_opencode_runtime_tested':any(v.get('config_valid') for v in probe.values()),'opencode_runtime':probe,'active_exploit_engine_complete':False,'active_layout':layout,'notes':['Optional recon commands are not required for offline use.','Tool and LLM provider setup must be verified on the destination PC.']}
