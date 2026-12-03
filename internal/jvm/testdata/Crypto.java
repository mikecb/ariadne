import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import java.security.cert.X509Certificate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Asks for a known number of each algorithm, so a test can compare what was
 * recorded. Waits for a line on standard input before starting and for
 * another before exiting. Given a port, it also makes one TLS connection to
 * it on this host. Creating an SSLContext makes the TLS stack check
 * which of its ciphers exist, RC4 and DES among them; those are not uses.
 */
public class Crypto {
    public static void main(String[] args) throws Exception {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        System.out.println("ready");
        in.readLine();
        SSLContext.getDefault();
        for (int i = 0; i < 3; i++) {
            KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
            g.initialize(256);
            KeyPair kp = g.generateKeyPair();
            Signature s = Signature.getInstance("SHA256withECDSA");
            s.initSign(kp.getPrivate());
            s.update(new byte[] {1});
            s.sign();
            // X25519 arrived in JDK 11; plain Diffie-Hellman is everywhere.
            KeyPair x = KeyPairGenerator.getInstance("DiffieHellman").generateKeyPair();
            KeyAgreement ka = KeyAgreement.getInstance("DiffieHellman");
            ka.init(x.getPrivate());
            ka.doPhase(x.getPublic(), true);
            ka.generateSecret();
            Cipher.getInstance("AES/GCM/NoPadding");
            Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            MessageDigest.getInstance("SHA-384");
        }
        if (args.length > 0) {
            // One TLS handshake, trusting whatever the server presents.
            TrustManager[] any = {new X509TrustManager() {
                public void checkClientTrusted(X509Certificate[] c, String a) {}
                public void checkServerTrusted(X509Certificate[] c, String a) {}
                public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
            }};
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, any, null);
            try (SSLSocket sock = (SSLSocket) ctx.getSocketFactory().createSocket("127.0.0.1", Integer.parseInt(args[0]))) {
                sock.startHandshake();
            }
        }
        System.out.println("done");
        in.readLine();
    }
}
