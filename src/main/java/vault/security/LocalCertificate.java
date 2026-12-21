package vault.security;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

/**
 * A self-signed certificate for this computer, built with nothing but the standard JDK.
 *
 * <p>The JDK has no public API for creating a certificate, so the small amount of DER encoding a
 * self-signed X.509 v3 certificate needs lives here. Nothing is fetched, no tool is called and no
 * internal {@code sun.*} class is used, so this keeps working on any normal JDK 21.
 *
 * <p>The certificate names the computer it was made on ({@code localhost}, {@code 127.0.0.1} and
 * {@code ::1}), carries the server key it belongs to, and is signed with that same key. It is a
 * convenient identity for a server running on the same machine as the client, not proof of who
 * runs the server: see {@link TlsSettings} for what that does and does not protect against.
 */
public final class LocalCertificate {

    private static final String KEY_ALGORITHM = "RSA";
    private static final String SIGNATURE_ALGORITHM = "SHA256withRSA";
    private static final int KEY_BITS = 2048;
    private static final int SERIAL_BYTES = 16;
    private static final long VALID_SECONDS = 3650L * 24L * 60L * 60L;
    private static final long CLOCK_SKEW_SECONDS = 24L * 60L * 60L;
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final DateTimeFormatter UTC_TIME =
            DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC);

    private static final String OID_ORGANIZATION = "2.5.4.10";
    private static final String OID_COMMON_NAME = "2.5.4.3";
    private static final String OID_SHA256_WITH_RSA = "1.2.840.113549.1.1.11";
    private static final String OID_BASIC_CONSTRAINTS = "2.5.29.19";
    private static final String OID_KEY_USAGE = "2.5.29.15";
    private static final String OID_SUBJECT_ALT_NAME = "2.5.29.17";
    private static final String OID_EXTENDED_KEY_USAGE = "2.5.29.37";
    private static final String OID_SERVER_AUTH = "1.3.6.1.5.5.7.3.1";
    private static final String ORGANIZATION = "Cyber Vault";

    private static final byte TAG_BOOLEAN = 0x01;
    private static final byte TAG_INTEGER = 0x02;
    private static final byte TAG_BIT_STRING = 0x03;
    private static final byte TAG_OCTET_STRING = 0x04;
    private static final byte TAG_NULL = 0x05;
    private static final byte TAG_OID = 0x06;
    private static final byte TAG_UTF8_STRING = 0x0C;
    private static final byte TAG_UTC_TIME = 0x17;
    private static final byte TAG_SEQUENCE = 0x30;
    private static final byte TAG_SET = 0x31;
    private static final byte TAG_VERSION_EXPLICIT = (byte) 0xA0;
    private static final byte TAG_EXTENSIONS_EXPLICIT = (byte) 0xA3;
    private static final byte TAG_DNS_NAME = (byte) 0x82;
    private static final byte TAG_IP_ADDRESS = (byte) 0x87;

    private final PrivateKey privateKey;
    private final X509Certificate certificate;

    private LocalCertificate(PrivateKey privateKey, X509Certificate certificate) {
        this.privateKey = privateKey;
        this.certificate = certificate;
    }

    /**
     * Makes a fresh key pair and a self-signed certificate for it.
     *
     * @param commonName   the name shown when someone inspects the certificate
     * @param dnsNames     host names the certificate is valid for, such as {@code localhost}
     * @param ipAddresses  IP addresses the certificate is valid for, such as {@code 127.0.0.1}
     */
    public static LocalCertificate generate(String commonName, List<String> dnsNames, List<String> ipAddresses) {
        if (commonName == null || commonName.isBlank()) {
            throw new IllegalArgumentException("A certificate needs a common name");
        }
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance(KEY_ALGORITHM);
            generator.initialize(KEY_BITS, RANDOM);
            KeyPair keyPair = generator.generateKeyPair();

            byte[] encoded = encode(commonName, dnsNames, ipAddresses, keyPair.getPublic());
            Signature signer = Signature.getInstance(SIGNATURE_ALGORITHM);
            signer.initSign(keyPair.getPrivate());
            signer.update(encoded);
            byte[] signature = signer.sign();

            byte[] certificateDer = sequence(encoded, algorithmIdentifier(), bitString(signature, 0));
            X509Certificate certificate = (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(certificateDer));
            certificate.verify(keyPair.getPublic());
            certificate.checkValidity();

            return new LocalCertificate(keyPair.getPrivate(), certificate);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Could not create a certificate for this computer", e);
        }
    }

    public PrivateKey getPrivateKey() {
        return privateKey;
    }

    public X509Certificate getCertificate() {
        return certificate;
    }

    // ------------------------------------------------------------- the certificate itself

    private static byte[] encode(String commonName, List<String> dnsNames, List<String> ipAddresses,
                                 PublicKey publicKey) {
        byte[] issuer = name(ORGANIZATION, commonName);
        Instant now = Instant.now();

        List<byte[]> extensions = new ArrayList<>();
        // Not a certificate authority: this certificate only ever stands for itself.
        extensions.add(extension(OID_BASIC_CONSTRAINTS, true, sequence()));
        // digitalSignature + keyEncipherment: enough for both TLS 1.2 and TLS 1.3 handshakes.
        extensions.add(extension(OID_KEY_USAGE, true, bitString(new byte[]{(byte) 0xA0}, 5)));
        extensions.add(extension(OID_EXTENDED_KEY_USAGE, false, sequence(oid(OID_SERVER_AUTH))));
        extensions.add(extension(OID_SUBJECT_ALT_NAME, false, subjectAlternativeNames(dnsNames, ipAddresses)));

        return sequence(
                explicit(TAG_VERSION_EXPLICIT, integer(BigInteger.valueOf(2))),
                integer(serialNumber()),
                algorithmIdentifier(),
                issuer,
                sequence(
                        utcTime(now.minusSeconds(CLOCK_SKEW_SECONDS)),
                        utcTime(now.plusSeconds(VALID_SECONDS))),
                issuer,
                publicKey.getEncoded(),
                explicit(TAG_EXTENSIONS_EXPLICIT, sequence(extensions.toArray(new byte[0][]))));
    }

    private static byte[] subjectAlternativeNames(List<String> dnsNames, List<String> ipAddresses) {
        List<byte[]> names = new ArrayList<>();
        if (dnsNames != null) {
            for (String dnsName : dnsNames) {
                if (dnsName != null && !dnsName.isBlank()) {
                    names.add(tlv(TAG_DNS_NAME, dnsName.trim().getBytes(StandardCharsets.US_ASCII)));
                }
            }
        }
        if (ipAddresses != null) {
            for (String ipAddress : ipAddresses) {
                if (ipAddress != null && !ipAddress.isBlank()) {
                    names.add(tlv(TAG_IP_ADDRESS, ipBytes(ipAddress.trim())));
                }
            }
        }
        if (names.isEmpty()) {
            throw new IllegalArgumentException("A certificate needs at least one host name or IP address");
        }
        return sequence(names.toArray(new byte[0][]));
    }

    private static byte[] ipBytes(String ipAddress) {
        try {
            return InetAddress.getByName(ipAddress).getAddress();
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("Not a usable IP address: " + ipAddress, e);
        }
    }

    private static BigInteger serialNumber() {
        byte[] bytes = new byte[SERIAL_BYTES];
        RANDOM.nextBytes(bytes);
        return new BigInteger(1, bytes).add(BigInteger.ONE);
    }

    private static byte[] algorithmIdentifier() {
        return sequence(oid(OID_SHA256_WITH_RSA), tlv(TAG_NULL, new byte[0]));
    }

    private static byte[] name(String organization, String commonName) {
        return sequence(
                set(sequence(oid(OID_ORGANIZATION), utf8(organization))),
                set(sequence(oid(OID_COMMON_NAME), utf8(commonName))));
    }

    private static byte[] extension(String oid, boolean critical, byte[] value) {
        byte[] encodedValue = octetString(value);
        if (critical) {
            return sequence(oid(oid), tlv(TAG_BOOLEAN, new byte[]{(byte) 0xFF}), encodedValue);
        }
        return sequence(oid(oid), encodedValue);
    }

    // ------------------------------------------------------------- small DER writer

    private static byte[] sequence(byte[]... parts) {
        return tlv(TAG_SEQUENCE, concat(parts));
    }

    private static byte[] set(byte[]... parts) {
        return tlv(TAG_SET, concat(parts));
    }

    private static byte[] integer(BigInteger value) {
        return tlv(TAG_INTEGER, value.toByteArray());
    }

    private static byte[] octetString(byte[] value) {
        return tlv(TAG_OCTET_STRING, value);
    }

    private static byte[] bitString(byte[] value, int unusedBits) {
        byte[] content = new byte[value.length + 1];
        content[0] = (byte) unusedBits;
        System.arraycopy(value, 0, content, 1, value.length);
        return tlv(TAG_BIT_STRING, content);
    }

    private static byte[] utf8(String value) {
        return tlv(TAG_UTF8_STRING, value.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] utcTime(Instant instant) {
        return tlv(TAG_UTC_TIME, UTC_TIME.format(instant).getBytes(StandardCharsets.US_ASCII));
    }

    private static byte[] explicit(byte tag, byte[] content) {
        return tlv(tag, content);
    }

    private static byte[] oid(String dotted) {
        String[] parts = dotted.split("\\.");
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        writeBase128(out, Long.parseLong(parts[0]) * 40L + Long.parseLong(parts[1]));
        for (int i = 2; i < parts.length; i++) {
            writeBase128(out, Long.parseLong(parts[i]));
        }
        return tlv(TAG_OID, out.toByteArray());
    }

    private static void writeBase128(ByteArrayOutputStream out, long value) {
        int groups = 1;
        long remaining = value;
        while ((remaining >>>= 7) != 0) {
            groups++;
        }
        for (int group = groups - 1; group >= 0; group--) {
            int chunk = (int) ((value >>> (7 * group)) & 0x7F);
            if (group != 0) {
                chunk |= 0x80;
            }
            out.write(chunk);
        }
    }

    private static byte[] tlv(byte tag, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(content.length + 6);
        out.write(tag);
        int length = content.length;
        if (length < 0x80) {
            out.write(length);
        } else if (length <= 0xFF) {
            out.write(0x81);
            out.write(length);
        } else if (length <= 0xFFFF) {
            out.write(0x82);
            out.write((length >>> 8) & 0xFF);
            out.write(length & 0xFF);
        } else {
            out.write(0x83);
            out.write((length >>> 16) & 0xFF);
            out.write((length >>> 8) & 0xFF);
            out.write(length & 0xFF);
        }
        out.write(content, 0, content.length);
        return out.toByteArray();
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            out.write(part, 0, part.length);
        }
        return out.toByteArray();
    }
}
