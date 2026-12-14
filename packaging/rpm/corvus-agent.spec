%global srcname corvus-agent

Name:           corvus-agent
Version:        %{?_version:%{_version}}%{!?_version:0.1.0}
Release:        1%{?dist}
Summary:        Security-hardened host credential rotation agent for Corvus

License:        MIT
URL:            https://github.com/mhahl/corvus-agent
Source0:        %{name}-%{version}.tar.gz
BuildArch:      noarch

BuildRequires:  python3-devel
BuildRequires:  python3-pip
BuildRequires:  python3-setuptools
BuildRequires:  python3-wheel
BuildRequires:  systemd-rpm-macros

Requires:       python3
%if 0%{?rhel} && 0%{?rhel} < 10
Requires:       python3-tomli
%endif
Requires:       openssh
Requires:       shadow-utils
%{?systemd_requires}

%description
corvus-agent automates periodic rotation of root and local user passwords
and SSH keys on Linux and FreeBSD hosts, escrowing new credentials to a
Corvus secrets vault via MachineAccount or Personal Access Tokens.

%prep
%autosetup -n %{name}-%{version}
%if 0%{?rhel} && 0%{?rhel} < 10
rm -f pyproject.toml
cat > setup.py << 'EOF'
from setuptools import find_packages, setup

setup(
    name="corvus-agent",
    version="%{version}",
    packages=find_packages(where="src"),
    package_dir={"": "src"},
    entry_points={"console_scripts": ["corvus-agent=corvus_agent.cli:main"]},
)
EOF
%endif

%build
%{__python3} -m pip wheel --no-deps --no-build-isolation --wheel-dir dist .

%install
%{__python3} -m pip install --no-deps --no-index --find-links dist --root=%{buildroot} --prefix=%{_prefix} corvus-agent

install -d -m 0750 %{buildroot}%{_sysconfdir}/corvus
install -m 0600 packaging/config.toml.example %{buildroot}%{_sysconfdir}/corvus/config.toml

install -d -m 0700 %{buildroot}%{_sharedstatedir}/corvus-agent

install -d -m 0755 %{buildroot}%{_unitdir}
install -m 0644 packaging/systemd/corvus-agent.service %{buildroot}%{_unitdir}/corvus-agent.service
install -m 0644 packaging/systemd/corvus-agent.timer %{buildroot}%{_unitdir}/corvus-agent.timer

%post
%systemd_post corvus-agent.timer corvus-agent.service

%preun
%systemd_preun corvus-agent.timer corvus-agent.service

%postun
%systemd_postun_with_restart corvus-agent.timer

%files
%license LICENSE
%doc README.md packaging/config.toml.example
%{_bindir}/corvus-agent
%{python3_sitelib}/corvus_agent/
%{python3_sitelib}/corvus_agent-*.dist-info/
%dir %attr(0750,root,root) %{_sysconfdir}/corvus
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/corvus/config.toml
%dir %attr(0700,root,root) %{_sharedstatedir}/corvus-agent
%{_unitdir}/corvus-agent.service
%{_unitdir}/corvus-agent.timer

%changelog
* Mon Dec 14 2026 Corvus Maintainers <security@corvus.local> - 0.1.0-1
- Initial release of corvus-agent for RHEL 9/10 and Fedora
