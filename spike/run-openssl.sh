#!/bin/bash
# M0 spike: run TLS handshakes with one OpenSSL build under uprobes and a
# separate, unprobed copy as the peer. Uprobes attach per inode, so the peer
# must be a different file for the counts to describe one side only.
#
# Usage: OSSL=/dir/with/builds spike/run-openssl.sh
#   $OSSL/<ver>/{bin,lib} for ver in 1.1.1 3.5, $OSSL/peer-3.5/{bin,lib};
#   the system OpenSSL is tested as "sys".
set -u
cd "$(dirname "$0")/.."
OSSL=${OSSL:?set OSSL to the directory holding the OpenSSL builds}
OUT=spike/results
mkdir -p "$OUT" "$OSSL/certs"
C=$OSSL/certs
# install_sw does not install an openssl.cnf; a minimal one is enough.
printf '[req]\ndistinguished_name=dn\n[dn]\n' >"$C/openssl.cnf"
E="env OPENSSL_CONF=$C/openssl.cnf"
P="$E LD_LIBRARY_PATH=$OSSL/peer-3.5/lib $OSSL/peer-3.5/bin/openssl"

mkcert() { # name, genpkey args...
	[ -f "$C/$1.crt" ] && return
	local n=$1; shift
	$P req -x509 -newkey "$@" -nodes -keyout "$C/$n.key" -out "$C/$n.crt" \
		-subj "/CN=localhost" -days 30 >/dev/null 2>&1 || echo "cert $n failed"
}
mkcert rsa rsa:2048
mkcert ec ec -pkeyopt ec_paramgen_curve:P-256
mkcert mldsa ML-DSA-65

port=24000
run() { # ver scenario role cert "server args" "client args"
	local ver=$1 sc=$2 role=$3 cert=$4 sargs=$5 cargs=$6
	local ut libs
	if [ "$ver" = sys ]; then
		ut="/usr/bin/openssl"
		libs="-lib /usr/lib/x86_64-linux-gnu/libssl.so.3 -lib /usr/lib/x86_64-linux-gnu/libcrypto.so.3"
	else
		ut="$E LD_LIBRARY_PATH=$OSSL/$ver/lib $OSSL/$ver/bin/openssl"
		libs="-lib $(ls $OSSL/$ver/lib/libssl.so.?* | head -1) -lib $(ls $OSSL/$ver/lib/libcrypto.so.?* | head -1)"
	fi
	local srv=$P cli=$P
	[ "$role" = server ] && srv=$ut || cli=$ut
	port=$((port + 1))
	local f="$OUT/$ver-$sc-$role.txt"
	bin/symprobe $libs -probes-file spike/symprobe/openssl.probes -- sh -c "
		timeout 20 $srv s_server -accept $port -cert $C/$cert.crt -key $C/$cert.key -naccept 1 -www $sargs >/dev/null 2>&1 &
		sleep 1
		timeout 15 $cli s_client -connect 127.0.0.1:$port $cargs </dev/null 2>&1 | grep -E 'Protocol|Ciphersuite|Cipher is|Server Temp Key|Negotiated TLS1.3 group|Peer signature type|Signature type|error' | sed 's/^/# /'
		wait" >"$f" 2>&1
	echo "$f: $(grep -c . "$f") lines, $(grep -E '^# ' "$f" | tr -s ' ' | tr '\n' ';')"
}

for ver in 1.1.1 sys 3.5; do
	for role in client server; do
		run $ver tls13-x25519-ecdsa $role ec "" "-tls1_3 -groups X25519"
		run $ver tls13-p256-rsa $role rsa "" "-tls1_3 -groups P-256"
		run $ver tls12-ecdhe-rsa $role rsa "" "-tls1_2"
	done
done
for role in client server; do
	run 3.5 tls13-mlkem-ecdsa $role ec "" "-tls1_3 -groups X25519MLKEM768"
	run 3.5 tls13-mlkem-mldsa $role mldsa "" "-tls1_3 -groups X25519MLKEM768"
done
