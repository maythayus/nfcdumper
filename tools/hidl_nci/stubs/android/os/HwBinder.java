package android.os;
public class HwBinder implements IHwBinder {
    public static IHwBinder getService(String iface, String instance) throws Exception { return null; }
    public static void configureRpcThreadpool(int max, boolean caller) {}
    public void onTransact(int code, HwParcel request, HwParcel reply, int flags) throws Exception {}
    public void transact(int code, HwParcel request, HwParcel reply, int flags) throws Exception {}
}
