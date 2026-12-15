# PSOpenAD Integration Environment

This contains a Vagrantfile and Ansible playbook that can be used to setup an AD environment to test PSOpenAD with.
The plan is to expand this environment setup to test out edge case scenarios that cannot be done through CI.

### Environment

The environment consists of:

##### Servers

- `DC01` - Root Domain Controller for `ldap.test`, Windows Server 2025
  - Also has AD Certificate Services installed as an Enterprise Root CA
- `DC02` - Child Domain Controller for `foo.ldap.test`, Windows Server 2025
- `DC03` - Child Domain Controller for `bar.ldap.test`, Windows Server 2025

Each DC has an LDAPS certificate issued by a custom CA generated under `cert_setup/`.
A KDS root key is also created in the forest so that group/delegated managed service accounts can be tested.

##### Users

- `vagrant`:`vagrant` - local administrator user on all hosts
- `LDAP\ldap`:`Password01` - domain user, member of `Domain Admins` and `Enterprise Admins`

### Running

[alai](https://alai.sh/) is used to install the Ansible collections defined in `alai.toml`/`alai.lock`.
It can be installed with `uv tool install alai-sh`.

To set up the environment run the following:

```bash
# Setup the virtual environment
uv venv
uv pip install ansible-core pypsrp
source .venv/bin/activate

# Setup the virtual machine in either Libvirt or VirtualBox
vagrant up

# Configure the virtual machines
alai run ansible-playbook main.yml -vv
```

The following tags are set for `main.yml`

* `windows`: Configure the Windows hosts only
