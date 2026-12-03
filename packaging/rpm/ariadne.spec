# Built by scripts/build-rpm.sh, which compiles the binary first and passes
# version and staging directory in. Nothing is compiled here.
Name:           ariadne
Version:        %{ariadne_version}
Release:        1
Summary:        Inventory of the cryptography actually used on a host
License:        Apache-2.0
URL:            https://github.com/mikecb/ariadne

# The binary is static and already stripped; rpmbuild's own stripping would
# also fail on a package built for another architecture.
%global debug_package %{nil}
%global __os_install_post %{nil}
%global _build_id_links none
AutoReqProv:    no

%description
Ariadne observes TLS and SSH handshakes, kernel cryptography and, for
workloads you choose, OpenSSL public-key operations, using eBPF. It reports
what is in use, checks it against policy profiles, and exports a CycloneDX
cryptographic bill of materials.

%install
cp -a %{ariadne_stage}/. %{buildroot}/

%files
%attr(0755,root,root) /usr/bin/ariadne
%attr(0644,root,root) /usr/lib/systemd/system/ariadne.service
%dir %attr(0755,root,root) /etc/ariadne
%config(noreplace) %attr(0640,root,root) /etc/ariadne/ariadne.env
%doc %attr(0644,root,root) /usr/share/doc/ariadne/README.md
%doc %attr(0644,root,root) /usr/share/doc/ariadne/NOTICE
%license %attr(0644,root,root) /usr/share/licenses/ariadne/LICENSE

%post
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || :
fi
if [ "$1" -eq 1 ]; then
	# First install: not started automatically, because it observes every
	# connection on the host. That should be a decision.
	echo "ariadne: run 'ariadne doctor', then 'systemctl enable --now ariadne' to start capturing."
fi

%preun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
	systemctl disable --now ariadne.service || :
fi

%postun
if [ -d /run/systemd/system ]; then
	systemctl daemon-reload || :
	if [ "$1" -ge 1 ]; then
		systemctl try-restart ariadne.service || :
	fi
fi
# Captures and the address-hashing salt in /var/lib/ariadne are left in
# place on removal, as RPM packages do; delete the directory to discard them.
