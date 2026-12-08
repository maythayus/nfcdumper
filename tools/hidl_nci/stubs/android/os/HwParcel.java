package android.os;
import java.util.ArrayList;

public class HwParcel {
    public HwParcel() {}
    public final native void writeInterfaceToken(String interfaceName);
    public final native void writeInt8(byte val);
    public final native void writeInt16(short val);
    public final native void writeInt32(int val);
    public final native void writeInt64(long val);
    public final native void writeFloat(float val);
    public final native void writeDouble(double val);
    public final native void writeBool(boolean val);
    public final native void writeString(String val);
    public final void writeInt8Vector(ArrayList<Byte> val) {}
    public final void writeInt32Vector(ArrayList<Integer> val) {}
    public final void writeStringVector(ArrayList<String> val) {}
    public final native void writeStrongBinder(IHwBinder binder);
    public final native void writeStatus(int status);
    public final native void send();
    public final native void verifySuccess();
    public final native void enforceInterface(String interfaceName);
    public final native byte readInt8();
    public final native short readInt16();
    public final native int readInt32();
    public final native long readInt64();
    public final native float readFloat();
    public final native double readDouble();
    public final native boolean readBool();
    public final native String readString();
    public final ArrayList<Byte> readInt8Vector() { return null; }
    public final ArrayList<Integer> readInt32Vector() { return null; }
    public final ArrayList<String> readStringVector() { return null; }
    public final native IHwBinder readStrongBinder();
    public final native void release();
    public final native void releaseTemporaryStorage();
}
