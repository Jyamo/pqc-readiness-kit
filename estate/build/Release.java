import java.security.KeyPairGenerator;
import java.util.Base64;

/** Create the key that signs release packages. */
public class Release {
    public static void main(String[] args) throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(4096);
        byte[] der = generator.generateKeyPair().getPublic().getEncoded();
        System.out.println("-----BEGIN PUBLIC KEY-----");
        System.out.println(Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der));
        System.out.println("-----END PUBLIC KEY-----");
    }
}
