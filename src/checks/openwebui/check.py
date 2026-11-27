"""Check the Open WebUI landing page and Authentik redirect, without login."""
import json
from _shared.common import report, ssh_python

REMOTE = r'''
import base64,json,sys,urllib.parse,urllib.request
p=json.loads(base64.urlsafe_b64decode(sys.argv[1]));base='https://'+p['host'];out={}
try:
 with urllib.request.urlopen(base+'/',timeout=10) as response:
  out['start_page']=response.status==200 and b'<html' in response.read(524288).lower()
 with urllib.request.urlopen(base+'/oauth/oidc/login',timeout=10) as response:
  out['authentik_login']=urllib.parse.urlsplit(response.url).hostname==p['authentik']
except Exception: pass
print(json.dumps(out))
'''

MANAGER = r'''
import base64,json,subprocess,sys
p=json.loads(base64.urlsafe_b64decode(sys.argv[1])); out={}
try:
 s=json.loads(subprocess.check_output(['docker','service','inspect',p['service']],timeout=10))[0]
 env={x.partition('=')[0]:x.partition('=')[2] for x in s['Spec']['TaskTemplate']['ContainerSpec'].get('Env',[]) if '=' in x}
 try: configs=json.loads(env.get('OPENAI_API_CONFIGS','{}'))
 except Exception: configs={}
 c=configs.get('0',{}) if isinstance(configs,dict) else {}
 ids=set(c.get('model_ids',[])) if isinstance(c,dict) and isinstance(c.get('model_ids',[]),list) else set()
 out['rag_embedding_model']=env.get('RAG_EMBEDDING_MODEL')=='local/qwen/qwen3-embedding-8b'
 out['rag_embedding_engine']=env.get('RAG_EMBEDDING_ENGINE')=='openai'
 out['rag_api_key_present']=bool(env.get('RAG_OPENAI_API_KEY'))
 out['chat_catalog_excludes_embedding']=not bool(ids & {'local/qwen/qwen3-embedding-8b','qwen3-embedding-8b'})
 out['default_chat_model']=env.get('DEFAULT_MODELS') in {'qwen/qwen3.8-27b','local/qwen/qwen3.8-27b'}
except Exception: pass
print(json.dumps(out))
'''


def check(profile: dict, include_chat_catalog: bool = False) -> bool:
    okay=True
    payload=json.dumps({'host':profile['domains']['openwebui'],'authentik':profile['domains']['authentik']})
    for name,node in profile['nodes'].items():
        success,output=ssh_python(node,REMOTE,payload)
        try: value=json.loads(output) if success else {}
        except ValueError: value={}
        for field in ('start_page','authentik_login'):
            passed=value.get(field) is True
            report('openwebui',name,field,passed);okay &= passed
    node=profile['nodes'][profile['deploymentNode']]
    payload=json.dumps({'service':profile['stack']+'_openwebui'})
    success,output=ssh_python(node,MANAGER,payload)
    try: value=json.loads(output) if success else {}
    except ValueError: value={}
    fields = ['rag_embedding_engine', 'rag_embedding_model', 'rag_api_key_present',
              'default_chat_model']
    if include_chat_catalog:
        fields.append('chat_catalog_excludes_embedding')
    for field in fields:
        passed=value.get(field) is True
        report('openwebui',profile['deploymentNode'],field,passed)
        okay &= passed
    return okay
