package bin.mt.signature;
import android.app.Application;
/** Test double of an MT-style signature killer: it is the manifest
 * Application and stores the real Application in a field, like the
 * real KillerApplication does. QPair must recover and restore it. */
public class KillerApplication extends Application {
    public static String originalApplication = "io.qpair.sample.SampleApplication";
}
