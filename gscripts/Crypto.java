import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.*;
public class Crypto extends GhidraScript {
  public void run() throws Exception {
    Memory mem=currentProgram.getMemory();
    FunctionManager fm=currentProgram.getFunctionManager();
    DecompInterface dec=new DecompInterface(); dec.openProgram(currentProgram);
    ConsoleTaskMonitor mon=new ConsoleTaskMonitor();
    // fonctions touchant 0x40021000 et 0x40022000 séparément
    for(long base:new long[]{0x40021000L,0x40022000L}){
      LinkedHashSet<Function> T=new LinkedHashSet<>();
      for(int off=0;off<0x400;off+=4){ long reg=base+off;
        byte[] pat={(byte)reg,(byte)(reg>>8),(byte)(reg>>16),(byte)(reg>>24)};
        Address a=mem.getMinAddress();
        while(a!=null){ Address h=mem.findBytes(a,pat,null,true,mon); if(h==null)break;
          Function f=fm.getFunctionContaining(h); if(f!=null)T.add(f); a=h.add(4);}
      }
      println("\n########## BASE 0x"+Long.toHexString(base)+" : "+T.size()+" fonctions ##########");
      for(Function f:T){
        DecompileResults r=dec.decompileFunction(f,90,mon);
        if(r==null||!r.decompileCompleted()) continue;
        String c=r.getDecompiledFunction().getC();
        // indices crypto/clé: beaucoup d'écritures séquentielles, "key", valeurs 6 octets
        boolean keyish = c.contains("[6]")||c.contains("* 6")||c.contains("0x60")||c.contains("key");
        println("--- "+f.getName()+" @"+f.getEntryPoint()+" ("+f.getBody().getNumAddresses()+"o)"+(keyish?"  <== key-ish":""));
        // n'imprimer que les petites
        if(f.getBody().getNumAddresses()<120){ String[] ls=c.split("\n"); for(int i=0;i<Math.min(28,ls.length);i++) println("   "+ls[i]); }
      }
    }
  }
}
