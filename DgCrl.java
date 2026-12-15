import java.io.FileReader;
import java.io.FileWriter;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.PrivateKey;
import java.security.Security;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.CRLNumber;
import org.bouncycastle.asn1.x509.CRLReason;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.Extensions;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.bouncycastle.asn1.x509.IssuingDistributionPoint;
import org.bouncycastle.cert.X509v2CRLBuilder;
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8DecryptorProviderBuilder;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemWriter;

/**
 * Builds and signs a CRL (dg-pki's helper: OpenSSL can't write an indirect CRL's per-entry certificate issuer).
 *
 * java -cp <bc jars> DgCrl.java direct|indirect <signer.pem> <signer.key> <days> <revoked.txt> <out.pem> label=cert.pem...
 *
 * revoked.txt: one line per revoked certificate, "<serial hex> <issuer label> <revocation time, ISO-8601> <reason>",
 * issuer labels resolved through the label=cert.pem arguments. An indirect CRL (signed by the CRL signer for
 * certificates other CAs issued) names each entry's issuer; a direct one only lists certificates the signer issued.
 * The key's passphrase comes from DG_PKI_PASS.
 */
public class DgCrl {
    public static void main(String[] args) throws Exception {
        if (args.length < 6) throw new IllegalArgumentException("usage: direct|indirect signer.pem signer.key days revoked.txt out.pem label=cert.pem...");
        boolean indirect = switch (args[0]) {
            case "indirect" -> true;
            case "direct" -> false;
            default -> throw new IllegalArgumentException("mode: direct or indirect");
        };
        Security.addProvider(new BouncyCastleProvider());
        X509Certificate signer = certificate(args[1]);
        PrivateKey key = key(args[2], System.getenv("DG_PKI_PASS"));
        int days = Integer.parseInt(args[3]);
        Map<String, X509Certificate> issuers = new HashMap<>();
        for (int i = 6; i < args.length; i++) {
            String[] pair = args[i].split("=", 2);
            issuers.put(pair[0], certificate(pair[1]));
        }

        Instant now = Instant.now();
        X500Name signerName = X500Name.getInstance(signer.getSubjectX500Principal().getEncoded());
        X509v2CRLBuilder crl = new X509v2CRLBuilder(signerName, Date.from(now))
            .setNextUpdate(Date.from(now.plus(Duration.ofDays(days))))
            .addExtension(Extension.cRLNumber, false, new CRLNumber(BigInteger.valueOf(now.getEpochSecond())))
            .addExtension(Extension.authorityKeyIdentifier, false, new JcaX509ExtensionUtils().createAuthorityKeyIdentifier(signer));
        if (indirect) {
            crl.addExtension(Extension.issuingDistributionPoint, true, new IssuingDistributionPoint(null, false, false, null, true, false));
        }
        for (String line : Files.readAllLines(Path.of(args[4]))) {
            line = line.strip();
            if (line.isEmpty() || line.startsWith("#")) continue;
            String[] f = line.split("\\s+");
            X509Certificate issuer = issuers.get(f[1]);
            if (issuer == null) throw new IllegalArgumentException("unknown issuer label: " + f[1]);
            boolean own = issuer.getSubjectX500Principal().equals(signer.getSubjectX500Principal());
            if (!indirect && !own) continue; // a direct CRL covers only what its signer issued
            if (indirect && own) continue;
            Extension reason = new Extension(Extension.reasonCode, false, CRLReason.lookup(reason(f[3])).getEncoded());
            Extensions extensions = indirect
                ? new Extensions(new Extension[] {
                    new Extension(Extension.certificateIssuer, true,
                        new GeneralNames(new GeneralName(X500Name.getInstance(issuer.getSubjectX500Principal().getEncoded()))).getEncoded()),
                    reason})
                : new Extensions(reason);
            crl.addCRLEntry(new BigInteger(f[0], 16), Date.from(Instant.parse(f[2])), extensions);
        }
        var holder = crl.build(new JcaContentSignerBuilder("ML-DSA-87").setProvider("BC").build(key));
        try (PemWriter out = new PemWriter(new FileWriter(args[5]))) {
            out.writeObject(new PemObject("X509 CRL", holder.getEncoded()));
        }
    }

    static int reason(String name) {
        return switch (name) {
            case "keyCompromise" -> CRLReason.keyCompromise;
            case "superseded" -> CRLReason.superseded;
            case "cessationOfOperation" -> CRLReason.cessationOfOperation;
            case "affiliationChanged" -> CRLReason.affiliationChanged;
            default -> throw new IllegalArgumentException("reason: keyCompromise, superseded, cessationOfOperation or affiliationChanged");
        };
    }

    static X509Certificate certificate(String path) throws Exception {
        try (var in = Files.newInputStream(Path.of(path))) {
            return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
        }
    }

    static PrivateKey key(String path, String pass) throws Exception {
        if (pass == null) throw new IllegalStateException("DG_PKI_PASS is not set");
        try (PEMParser parser = new PEMParser(new FileReader(path))) {
            var info = ((PKCS8EncryptedPrivateKeyInfo) parser.readObject())
                .decryptPrivateKeyInfo(new JceOpenSSLPKCS8DecryptorProviderBuilder().setProvider("BC").build(pass.toCharArray()));
            return new JcaPEMKeyConverter().setProvider("BC").getPrivateKey(info);
        }
    }
}
