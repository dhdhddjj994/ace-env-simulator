package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.detection.CheckSupport;
import com.ace.envsimulator.model.DetectionResult;
import java.util.ArrayList;
import java.util.List;

public final class RiskPackageProcessCheck extends BaseCheck {
    private static final String[] RULES = {
            "cn.com.opda.gamemaster", "cn.mc1.sq", "com.muzhiwan.gamehelper", "pj.ishuaji.cheat",
            "com.www.gamespeeder", "armbin", "binarm", "com.cih.game_cih", "com.huang.hl",
            "com.paojiao.youxia", "com.saitesoft.gamecheater", "com.xiongmaoxia.gameassistant",
            "com.yx.youxia", "com.gmd.speedtime", "org.sbtools.gamespeed", "com.xiaojianjian.sw.app",
            "org.sbtools.master", "gamehacker", "com.cyjh.gundam", "com.cyjh.mobileanjian",
            "com.jbbl.handjingling", "com.scriptelf", "net.aisence.Touchelper",
            "com.cyjh.gundam.service.ScriptService.p", "com.scriptelf.oneclickplay", "com.steady.autosimulate",
            "com.bayviewtech.game.roach", "com.ifengwoo.zyjdkj", "com.dr.nr", "com.zdnewproject",
            "com.diaobaosq", "com.kascend.chushou.lu", "com.leifeng.gametools",
            "com.dimonvideo.luckypatcher", "InAppBillingService.LUCK", "com.keramidas.TitaniumBackup",
            "com.flamingo.xxrgplugin", "com.dragon.android.pandaspace", "com.mf.guagua.ttfwks",
            "com.huluxia.gametools", "xxAssistant", "ui.robot.rotatedonate", "com.tgp.autologin",
            "com.uhaozu.autoapp", "cc.rs.gc", "com.uhaozu.app", "com.jym.mall",
            "com.zhanghaodaren.m_wzz", "com.tsy.tsy", "com.wanhaoba520.app", "com.daofeng.zuhaowan",
            "com.wuba.zhuanzhuan", "com.bdkj.LightningGameRental", "com.jj.jiasu", "com.speed.chick",
            "com.xh.kancn", "com.zx.a2_quickfox", "com.github.shadowsocks", "com.bige0.shadowsocksr",
            "co.solovpn", "com.fobwifi.transocks", "com.sticktoit", "bin.mt.plus",
            "com.speedsoftware.rootexplorer"
    };
    public RiskPackageProcessCheck() { super("risk.packages.processes", "应用与进程", "风险包与可见进程"); }
    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        List<String> hits = new ArrayList<>();
        List<String> packages = CheckSupport.visiblePackages(context);
        List<String> processes = CheckSupport.readableProcCmdlines();
        processes = new ArrayList<>(processes);
        processes.removeAll(java.util.Collections.singleton(context.getPackageName()));
        for (String pkg : packages) {
            for (String rule : RULES) if (pkg.equals(rule)) hits.add("package:" + pkg);
        }
        for (String process : processes) {
            for (String rule : RULES) if (process.equals(rule) || process.startsWith(rule + ":")) hits.add("process:" + process);
        }
        String rule = "只匹配可见包名和同名进程或其子进程，出现工具包名不能证明 Root 或违规行为。";
        String counts = "可见包数=" + packages.size() + "\n可读进程数=" + processes.size() + "\n静态规则数=" + RULES.length;
        if (!hits.isEmpty()) return suspicious(start, "发现列表中的应用或进程", counts + "\n" + String.join("\n", hits), rule);
        if (packages.isEmpty()) return restricted(start, "应用列表不可读", counts, rule);
        if (processes.isEmpty()) return restricted(start, "可见包未匹配，其他进程名不可读", counts, rule);
        return pass(start, "可见范围内未命中静态规则", counts, rule);
    }
}
