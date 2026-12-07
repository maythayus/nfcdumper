import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import java.util.*;
public class CipherScan extends GhidraScript {
  public void run() throws Exception {
    FunctionManager fm=currentProgram.getFunctionManager();
    Listing lst=currentProgram.getListing();
    ArrayList<Object[]> rows=new ArrayList<>();
    for(Function f:fm.getFunctions(true)){
      int eor=0,shift=0,and=0,tot=0;
      InstructionIterator it=lst.getInstructions(f.getBody(),true);
      while(it.hasNext()){
        Instruction ins=it.next(); tot++;
        String m=ins.getMnemonicString().toUpperCase();
        if(m.startsWith("EOR")) eor++;
        else if(m.startsWith("LSL")||m.startsWith("LSR")||m.startsWith("ROR")||m.startsWith("ASR")) shift++;
        else if(m.startsWith("AND")||m.startsWith("BIC")) and++;
      }
      if(tot>20){
        double score=(eor*3.0+shift+and*0.5)/tot;
        rows.add(new Object[]{f.getName(),f.getEntryPoint().toString(),tot,eor,shift,and,score});
      }
    }
    rows.sort((a,b)->Double.compare((double)b[6],(double)a[6]));
    println("### TOP 18 fonctions crypto-like ###");
    println(String.format("%-20s %-10s %5s %4s %4s %4s %6s","fonction","addr","tot","EOR","SH","AND","score"));
    for(int i=0;i<18 && i<rows.size();i++){ Object[] r=rows.get(i);
      println(String.format("%-20s %-10s %5d %4d %4d %4d %6.2f", r[0],r[1],r[2],r[3],r[4],r[5],(double)r[6])); }
    int totalEor=0; for(Object[] r:rows) totalEor+=(int)r[3];
    println("\nTotal EOR firmware: "+totalEor);
  }
}
