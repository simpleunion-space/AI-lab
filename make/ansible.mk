.PHONY: ansible-plan ansible-prepare ansible-apply ansible-recover

SCOPE ?= full
SSH_KNOWN_HOSTS ?= $(HOME)/.ssh/known_hosts
SSH_SETUP_PUBLIC_KEY ?= $(HOME)/.ssh/setup.pub

export INSTALLATION SCOPE NAME RUN_ID RELEASE_ROOT
export SSH_AUTH_SOCK SSH_KNOWN_HOSTS SSH_SETUP_PUBLIC_KEY

HELP_EXTRA = @"$(PYTHON)" -B tools/scripts/run_ansible.py --make-help

verify build tests ansible-plan ansible-prepare ansible-apply ansible-recover: | .tmp

.tmp:
	@"$(PYTHON)" -B -c "from pathlib import Path; Path('.tmp').mkdir(exist_ok=True)"

ansible-plan:
	@docker compose -f tools/docker/verify.yaml run --rm verify python -B tools/scripts/run_ansible.py plan

ansible-prepare ansible-apply ansible-recover:
	@docker compose -f tools/docker/build.yaml run --rm build python -B tools/scripts/run_ansible.py $(@:ansible-%=%)
