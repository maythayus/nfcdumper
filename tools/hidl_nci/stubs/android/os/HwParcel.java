package android.os;
import java.util.ArrayList;
public class HwParcel {
    public void writeInterfaceToken(String s) {}
    public void writeStrongBinder(IHwBinder b) {}
    public void writeInt8Vector(ArrayList<Byte> v) {}
    public void writeStatus(int s) {}
    public void send() {}
    public void verifySuccess() {}
    public int readInt32() { return 0; }
    public ArrayList<Byte> readInt8Vector() { return new ArrayList<>(); }
    public void enforceInterface(String s) {}
}
