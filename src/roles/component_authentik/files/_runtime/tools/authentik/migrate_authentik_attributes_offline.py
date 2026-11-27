#!/usr/bin/env python3
"""Offline Authentik ORM migration with a PostgreSQL connection fence.

Requires an independently enforced host-level maintenance guard: Authentik
server and worker must be drained and stopped throughout this process. This
worker must run in an isolated pinned Authentik image, with PostgreSQL access
and protected input/backup mounts, without ingress or Docker socket. A
root-only guard attestation is not itself proof that a service stays stopped;
the host guard must enforce and verify that lifecycle.

Unlike the Authentik HTTP API, all selected ORM saves occur in one database
transaction under an ACCESS EXCLUSIVE lock. Other database connections are
never terminated. New database connections are temporarily disabled and are
restored in finally. A control connection to database postgres is established
and tested before the fence, for both normal and crash recovery.
"""
from __future__ import annotations
import argparse
from contextlib import contextmanager
import datetime
import json
import os
from pathlib import Path
import re
import sys
import time
import uuid
sys.dont_write_bytecode = True

from components.authentik.attributes import AttributeConfigurationError, json_equal
from migrate_authentik_attributes import (MigrationError, backup, load_config, load_service_seed,
                                          plan_digest, protected_file, records_for)

SAFE_FAILURE_CODES={
    'Other database sessions did not drain during maintenance window':'database_sessions_not_drained',
    'Database client appeared during fence acquisition':'database_client_appeared_during_fence',
    'Database is already fenced or role cannot manage it':'database_fence_precondition_failed',
    'Selected account state differs from the approved plan':'account_plan_changed',
    'Selected accounts are missing or ambiguous':'selected_accounts_unavailable',
    'ORM post-save verification failed':'post_save_verification_failed',
}
SAFE_EXCEPTION_CODES={
    'OperationalError':'database_driver_error','InterfaceError':'database_driver_error',
    'DatabaseError':'database_driver_error','ProgrammingError':'database_driver_error',
    'IntegrityError':'database_integrity_error','DataError':'database_integrity_error',
    'InternalError':'database_driver_error','NotSupportedError':'database_driver_error',
    'ImportError':'worker_dependency_error','ModuleNotFoundError':'worker_dependency_error',
    'OSError':'worker_io_error','PermissionError':'worker_io_error','TimeoutError':'worker_io_error',
    'TypeError':'worker_programming_error','KeyError':'worker_programming_error',
    'AttributeError':'worker_programming_error','IndexError':'worker_programming_error',
    'NameError':'worker_programming_error','AssertionError':'worker_programming_error',
    'ValueError':'worker_validation_error','RuntimeError':'worker_runtime_error',
}
SAFE_DIAGNOSTIC_TYPES=frozenset(SAFE_EXCEPTION_CODES)|frozenset({
    'ImproperlyConfigured','AppRegistryNotReady','ConnectionDoesNotExist','DatabaseError',
    'OperationalError','InterfaceError','IntegrityError','DataError','InternalError',
    'NotSupportedError','MigrationError','ValidationError','SystemExit',
})


def safe_failure_code(error):
    if isinstance(error,MigrationError):
        return SAFE_FAILURE_CODES.get(str(error),'migration_error')
    if isinstance(error,AttributeConfigurationError):
        return 'attribute_configuration_error'
    return SAFE_EXCEPTION_CODES.get(type(error).__name__,'worker_error')


def safe_failure_type(error):
    """Expose only a fixed allowlist of exception class names, never messages."""
    name=type(error).__name__
    return name if name in SAFE_DIAGNOSTIC_TYPES else 'unknown'


def guard_attestation(path, database):
    try:
        value=json.loads(protected_file(path,65536))
        if (not isinstance(value,dict) or set(value)!={'version','database','verifiedAt','services'}
                or value['version']!=1 or value['database']!=database
                or type(value['verifiedAt']) is not int or not int(time.time())-60<=value['verifiedAt']<=int(time.time())+5
                or not isinstance(value['services'],list) or len(value['services'])!=2):
            raise ValueError
        roles=set()
        for service in value['services']:
            if (not isinstance(service,dict) or set(service)!={'role','id','desiredReplicas','activeTasks'}
                    or service['role'] not in {'server','worker'} or service['role'] in roles
                    or not re.fullmatch(r'[a-z0-9]{25}',str(service['id']))
                    or type(service['desiredReplicas']) is not int or service['desiredReplicas']!=0
                    or type(service['activeTasks']) is not int or service['activeTasks']!=0):
                raise ValueError
            roles.add(service['role'])
        return value
    except (OSError,ValueError,TypeError,KeyError):
        raise MigrationError('A current protected host guard attestation is required') from None


def external_database_sessions(control, database, target_pid):
    with control.cursor() as cursor:
        cursor.execute('SELECT pid FROM pg_stat_activity WHERE datname = %s AND pid <> %s',
                       [database, target_pid])
        return cursor.fetchall()


def wait_for_external_database_sessions(control, database, target_pid, timeout=30):
    """Let stopped Authentik task connections close; never terminate other sessions."""
    deadline=time.monotonic()+timeout
    while external_database_sessions(control,database,target_pid):
        if time.monotonic()>=deadline:
            raise MigrationError('Other database sessions did not drain during maintenance window')
        time.sleep(0.25)


@contextmanager
def connection_fence(connection, database):
    """Keep target ORM connection and independent postgres control connection."""
    from django.db import connections, transaction
    connection.ensure_connection()
    if connection.in_atomic_block or not connection.get_autocommit():
        raise MigrationError('ORM connection must begin outside a transaction')
    with connection.cursor() as cursor:
        cursor.execute('SELECT current_database(), pg_backend_pid(), current_user')
        actual,target_pid,target_user=cursor.fetchone()
    if actual!=database or actual=='postgres':
        raise MigrationError('ORM connection targets the wrong database')
    control=connection.copy(alias='ai_stand_fence_'+uuid.uuid4().hex)
    control.settings_dict['NAME']='postgres'
    # Authentik installs Django PostgreSQL connection-created receivers that
    # resolve connections by alias; register the temporary wrapper first.
    connections[control.alias]=control
    fence_attempted=False
    try:
        control.ensure_connection()
        control.set_autocommit(True)
        with control.cursor() as cursor:
            cursor.execute('SELECT current_database(), current_user')
            control_database,control_user=cursor.fetchone()
            if control_database!='postgres' or control_user!=target_user:
                raise MigrationError('Cannot verify independent PostgreSQL recovery connection')
            cursor.execute('SELECT datallowconn, pg_has_role(current_user, datdba, %s) '
                           'FROM pg_database WHERE datname = %s',['MEMBER',database])
            row=cursor.fetchone()
            if row is None or row[0] is not True or row[1] is not True:
                raise MigrationError('Database is already fenced or role cannot manage it')
            quoted=control.ops.quote_name(database)
            # The command can succeed even if its response is interrupted.
            # Always attempt recovery after issuing it, including that case.
            fence_attempted=True
            cursor.execute('ALTER DATABASE '+quoted+' ALLOW_CONNECTIONS false')
            wait_for_external_database_sessions(control,database,target_pid)
        with transaction.atomic(using=connection.alias):
            with connection.cursor() as cursor:
                cursor.execute("SET LOCAL lock_timeout = '3s'")
                cursor.execute('LOCK TABLE '+connection.ops.quote_name('authentik_core_user')+' IN ACCESS EXCLUSIVE MODE')
            with control.cursor() as cursor:
                if external_database_sessions(control,database,target_pid):
                    raise MigrationError('Database client appeared during fence acquisition')
            yield
    finally:
        if fence_attempted:
            try:
                with control.cursor() as cursor:
                    cursor.execute('ALTER DATABASE '+control.ops.quote_name(database)+' ALLOW_CONNECTIONS true')
                    cursor.execute('SELECT datallowconn FROM pg_database WHERE datname=%s',[database])
                    if cursor.fetchone() != (True,):
                        raise RuntimeError('database connection fence restoration did not verify')
            except Exception:
                print('attribute migration: database connection fence restoration failed; run offline recovery',file=sys.stderr)
                raise
        control.close()
        del connections[control.alias]


class LockedOrmInventory:
    def __init__(self,users):
        self.users={u.username:u for u in users}

    def find_user(self,name,scope,service_account):
        user=self.users.get(name)
        if (scope not in {'service','service-key','user'} or user is None or type(user.is_active) is not bool
                or (scope in {'service','service-key'}) != (str(user.type)=='service_account')
                or (scope=='service' and name!=service_account)
                or (scope=='service' and user.is_active is not True)
                or (scope=='service-key' and name==service_account)):
            raise MigrationError('Selected Authentik account no longer matches its scope')
        return {'username':user.username,'pk':user.pk,'uuid':str(user.uuid),'type':str(user.type),
                'is_active':user.is_active,'attributes':user.attributes}


def migrate_orm(connection,User,accounts,service_account,token,seed,approved,backup_root,database,guard):
    guard_attestation(guard,database)
    with connection_fence(connection,database):
        guard_attestation(guard,database)
        users=list(User.objects.select_for_update().filter(username__in=[n for n,_ in accounts]).order_by('username'))
        if len(users)!=len(accounts):
            raise MigrationError('Selected accounts are missing or ambiguous')
        inventory=LockedOrmInventory(users)
        records=records_for(inventory,accounts,service_account,seed)
        import hmac
        if not hmac.compare_digest(plan_digest(records,token,seed),approved):
            raise MigrationError('Selected account state differs from the approved plan')
        path=backup(records,backup_root)
        print(json.dumps({'state':'backup_verified','backup':str(path)},sort_keys=True),flush=True)
        guard_attestation(guard,database)
        for record in records:
            user=inventory.users[record['username']]
            if (user.pk!=record['pk'] or str(user.uuid)!=record['uuid']
                    or user.username!=record['username'] or str(user.type)!=record['accountType']
                    or user.is_active is not record['isActive']
                    or not json_equal(user.attributes,record['attributes'])):
                raise MigrationError('Selected account changed after locking')
            if not json_equal(user.attributes,record['desired']):
                user.attributes=record['desired']
                user.save(update_fields=['attributes'])
        for record in records:
            user=User.objects.get(pk=record['pk'])
            if (str(user.uuid)!=record['uuid'] or user.username!=record['username']
                    or str(user.type)!=record['accountType'] or user.is_active is not record['isActive']
                    or not json_equal(user.attributes,record['desired'])):
                raise MigrationError('ORM post-save verification failed')
    return path


def recover(connection,database):
    """Recovery only after confirming no migration is active and services stay stopped."""
    from django.db import connections
    control=connection.copy(alias='ai_stand_recover_'+uuid.uuid4().hex)
    control.settings_dict['NAME']='postgres'
    connections[control.alias]=control
    try:
        control.ensure_connection();control.set_autocommit(True)
        with control.cursor() as cursor:
            cursor.execute('SELECT datallowconn, pg_has_role(current_user, datdba, %s) FROM pg_database WHERE datname=%s',['MEMBER',database])
            row=cursor.fetchone()
            if row is None or row[1] is not True:
                raise MigrationError('Cannot verify database owner for recovery')
            if row[0] is False:
                cursor.execute('ALTER DATABASE '+control.ops.quote_name(database)+' ALLOW_CONNECTIONS true')
            cursor.execute('SELECT datallowconn FROM pg_database WHERE datname=%s',[database])
            if cursor.fetchone()!=(True,):
                raise MigrationError('Database connection recovery did not verify')
    finally:
        control.close()
        del connections[control.alias]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--database',required=True)
    parser.add_argument('--guard-attestation',type=Path,required=True)
    mode=parser.add_mutually_exclusive_group(required=True)
    mode.add_argument('--apply',action='store_true');mode.add_argument('--recover',action='store_true')
    parser.add_argument('--account',action='append',default=[])
    parser.add_argument('--plan-hash');parser.add_argument('--backup-root',type=Path);parser.add_argument('--service-seed',type=Path)
    parser.add_argument('--service-seed-evidence-root',type=Path)
    args=parser.parse_args()
    if not hasattr(os,'geteuid') or os.geteuid()!=0 or not re.fullmatch(r'[a-zA-Z_][a-zA-Z0-9_-]{0,62}',args.database):
        raise MigrationError('Root and a valid database identifier are required')
    guard_attestation(args.guard_attestation,args.database)
    from authentik.root.setup import setup
    setup()
    import django
    django.setup()
    from django.db import connection
    if args.recover:
        if args.account or args.plan_hash or args.backup_root or args.service_seed or args.service_seed_evidence_root:
            raise MigrationError('Recovery accepts no migration inputs')
        recover(connection,args.database)
        print(json.dumps({'state':'database_connections_restored'}))
        return
    # This worker must only be launched by guarded_authentik_maintenance.py
    # through the pinned isolated executor. The attestation alone is not a
    # lifecycle fence: the guard keeps server/worker stopped and checks their
    # exact specs, while connection_fence refuses every other DB session.
    if (not args.account or not args.plan_hash or not re.fullmatch(r'[a-f0-9]{64}',args.plan_hash)
            or args.backup_root is None):
        raise MigrationError('Apply requires explicit accounts, approved plan and backup root')
    if (args.service_seed is None) != (args.service_seed_evidence_root is None):
        raise MigrationError('Service seed and its protected evidence staging root must be supplied together')
    accounts=[]
    for item in args.account:
        if not re.fullmatch(r'[A-Za-z0-9_.@-]{1,150}=(service|service-key|user)',item):
            raise MigrationError('Invalid explicit account selector')
        name,scope=item.rsplit('=',1)
        if any(x[0]==name for x in accounts):
            raise MigrationError('Duplicate account selector')
        accounts.append((name,scope))
    _,token,service_account=load_config(args.config)
    seed=load_service_seed(args.service_seed,args.service_seed_evidence_root) if args.service_seed else None
    if any(scope=='service' for _,scope in accounts) and seed is None:
        raise MigrationError('Service account migration requires verified service seed')
    from authentik.core.models import User
    path=migrate_orm(connection,User,accounts,service_account,token,seed,args.plan_hash,args.backup_root,args.database,args.guard_attestation)
    print(json.dumps({'state':'orm_attributes_migrated','backup':str(path),'accounts':len(accounts)},sort_keys=True))


if __name__=='__main__':
    try:
        main()
    except SystemExit as error:
        if error.code in (None,0):
            raise
        print(json.dumps({'status':'failed','failureCode':'worker_runtime_error',
                          'failureType':'SystemExit'},sort_keys=True),file=sys.stderr)
        raise SystemExit(1) from None
    except Exception as error:
        print(json.dumps({'status':'failed','failureCode':safe_failure_code(error),
                          'failureType':safe_failure_type(error)},sort_keys=True),file=sys.stderr)
        raise SystemExit(1) from None
