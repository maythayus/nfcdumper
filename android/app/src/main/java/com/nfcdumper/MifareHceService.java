package com.nfcdumper;

import android.nfc.cardemulation.HostApduService;
import android.os.Bundle;

public class MifareHceService extends HostApduService {
    @Override
    public byte[] processCommandApdu(byte[] commandApdu, Bundle extras) {
        return new byte[]{(byte)0x6F, (byte)0x00};
    }

    @Override
    public void onDeactivated(int reason) {
    }
}
