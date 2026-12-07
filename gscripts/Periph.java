import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.mem.*;
import ghidra.util.task.ConsoleTaskMonitor;
import java.util.*;
public class Periph extends GhidraScript {
  public void run() throws Exception {
    Memory mem=currentProgram.getMemory();
    FunctionManager fm=currentProgram.getFunctionManager();
    DecompInterface dec=new DecompInterface(); dec.openProgram(currentProgram);
    ConsoleTaskMonitor mon=new ConsoleTaskMonitor();
    // fonctions touchant 0x40084000 (candidat crypto) et 0x40021000/0x40022000
    long[] bases={0x40084000L,0x40021000L,0x40022000L};
    LinkedHashSet<Function> T=new LinkedHashSet<>();
    for(long base:bases) for(int off=0; off<0x200; off+=4){
      long reg=base+off;
      byte[] pat={(byte)reg,(byte)(reg>>8),(byte)(reg>>16),(byte)(reg>>24)};
      Address a=mem.getMinAddress();
      while(a!=null){ Address h=mem.findBytes(a,pat,null,true,mon); if(h==null)break;
        Function f=fm.getFunctionContaining(h); if(f!=null)T.add(f); a=h.add(4);}
    }
    println("### fonctions touchant 0x40084000/21000/22000 : "+T.size()+" ###");
    // décompiler les 3 plus petites + chercher patterns clé/crypto
    ArrayList<Function> fns=new ArrayList<>(T);
    fns.sort((x,y)->Long.compare(x.getBody().getNumAddresses(),y.getBody().getNumAddresses()));
    int k=0;
    for(Function f:fns){
      if(k++>=4) break;
      println("\n===== "+f.getName()+" @"+f.getEntryPoint()+" ("+f.getBody().getNumAddresses()+"o) =====");
      DecompileResults r=dec.decompileFunction(f,90,mon);
      if(r!=null&&r.decompileCompleted()){
        String c=r.getDecompiledFunction().getC();
        String[] ls=c.split("\n"); for(int i=0;i<Math.min(40,ls.length);i++) println(ls[i]);
      }
    }
  }
}
