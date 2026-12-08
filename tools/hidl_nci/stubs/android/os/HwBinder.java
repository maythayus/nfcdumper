package android.os;
import java.util.NoSuchElementException;

public abstract class HwBinder implements IHwBinder {
    public HwBinder() {}
    public static final native void configureRpcThreadpool(long maxThreads, boolean callerWillJoin);
    public static final native void joinRpcThreadpool();
    public static final IHwBinder getService(String iface, String instance) throws RemoteException, NoSuchElementException { return null; }
    public static final native IHwBinder getService(String iface, String instance, boolean retry) throws RemoteException, NoSuchElementException;
    public final native void registerService(String serviceName) throws RemoteException;
    public final native void transact(int code, HwParcel request, HwParcel reply, int flags) throws RemoteException;
    public abstract void onTransact(int code, HwParcel request, HwParcel reply, int flags) throws RemoteException;
    public boolean linkToDeath(DeathRecipient r, long c) { return false; }
    public boolean unlinkToDeath(DeathRecipient r) { return false; }
    public IHwInterface queryLocalInterface(String descriptor) { return null; }
}
