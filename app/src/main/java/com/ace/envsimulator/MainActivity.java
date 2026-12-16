package com.ace.envsimulator;

import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.drawable.ColorDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.View;
import android.view.ViewGroup;
import android.view.Window;
import android.widget.Button;
import android.widget.ScrollView;
import android.widget.TextView;
import android.widget.Toast;
import androidx.appcompat.app.AlertDialog;
import androidx.appcompat.app.AppCompatActivity;
import androidx.recyclerview.widget.LinearLayoutManager;
import com.ace.envsimulator.databinding.ActivityMainBinding;
import com.ace.envsimulator.detection.BasicDetectionCatalog;
import com.ace.envsimulator.detection.BasicResultInterpreter;
import com.ace.envsimulator.detection.DetectionCheck;
import com.ace.envsimulator.detection.ScanSession;
import com.ace.envsimulator.detection.SequentialDetectionRunner;
import com.ace.envsimulator.model.DetectionResult;
import com.ace.envsimulator.model.DetectionStatus;
import com.ace.envsimulator.report.ReportRepository;
import com.ace.envsimulator.ui.DetectionResultAdapter;
import com.ace.envsimulator.ui.DetectionResultAdapter.ListItem;
import com.ace.envsimulator.ui.DetectionResultAdapter.ResultItem;
import com.ace.envsimulator.ui.DetectionResultAdapter.SectionItem;
import java.io.File;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public final class MainActivity extends AppCompatActivity {
    private final ScanSession session = new ScanSession();
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final Runnable refresh = () -> startScan(true);
    private final DetectionResultAdapter adapter = new DetectionResultAdapter(this::showDetail);
    private ActivityMainBinding binding;
    private Future<?> active;
    private boolean visible, partial;
    private int generation;
    private View filter;

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        binding = ActivityMainBinding.inflate(getLayoutInflater());
        setContentView(binding.getRoot());
        binding.resultList.setLayoutManager(new LinearLayoutManager(this));
        binding.resultList.setAdapter(adapter);
        filter = binding.filterAll;
        for (View chip : filters()) chip.setOnClickListener(v -> {
            filter = v;
            renderRows();
            binding.resultList.scrollToPosition(0);
        });
        binding.scanButton.setOnClickListener(v -> startScan(false));
        binding.exportButton.setOnClickListener(v -> exportReport());
        binding.watch.setOnCheckedChangeListener((v, enabled) -> {
            if (!enabled && active != null && partial) cancelScan();
            scheduleRefresh();
        });
        binding.versionLabel.setOnClickListener(v -> new AlertDialog.Builder(this)
                .setTitle(getString(R.string.app_name) + " " + getString(R.string.version))
                .setMessage("无需 Root 或存储授权。仅在本页可见且开启复查时，每 20 秒更新 "
                        + BasicDetectionCatalog.refresh().size() + " 个动态项目。\n\n"
                        + "受限表示访问被系统限制，未提供表示没有可用数据，不兼容表示接口或格式不受支持，失败表示本次执行出错。"
                        + "这些状态不增加风险数。\n\n点「Root」可查看结论采用的项目。系统分区受限、FUSE 挂载、"
                        + "调试和模拟器线索不作为 Root 证据。\n\n报告只在点击导出时生成，可能包含设备指纹和命中的包名。")
                .setPositiveButton(R.string.close, null).show());
    }

    @Override protected void onStart() {
        super.onStart();
        visible = true;
        if (session.rows().isEmpty()) startScan(false);
        else scheduleRefresh();
    }

    @Override protected void onStop() {
        visible = false;
        ui.removeCallbacks(refresh);
        if (active != null) cancelScan();
        super.onStop();
    }

    @Override protected void onDestroy() {
        worker.shutdownNow();
        ui.removeCallbacksAndMessages(null);
        super.onDestroy();
    }

    private void scheduleRefresh() {
        ui.removeCallbacks(refresh);
        if (visible && active == null && binding.watch.isChecked() && !session.rows().isEmpty())
            ui.postDelayed(refresh, 20_000L);
    }

    private void cancelScan() {
        generation++;
        active.cancel(true);
        active = null;
        render();
    }

    private void startScan(boolean dynamic) {
        if (!visible || active != null || (dynamic && !binding.watch.isChecked())) return;
        ui.removeCallbacks(refresh);
        partial = dynamic;
        final int ticket = ++generation;
        List<DetectionCheck> checks = dynamic ? BasicDetectionCatalog.refresh() : BasicDetectionCatalog.create();
        binding.progress.setMax(checks.size());
        binding.progress.setProgress(0);
        binding.scanButton.setEnabled(false);
        binding.exportButton.setEnabled(false);
        String prefix = dynamic ? "正在复查 " : "正在检测 ";
        binding.stageText.setText(prefix + "0 / " + checks.size());
        if (session.rows().isEmpty()) {
            binding.summaryTitle.setText("正在读取本机可见信息");
            binding.summaryDetail.setText("无需 Root · 不执行提权或写入测试");
        }
        List<ListItem> preview = new ArrayList<>();
        active = worker.submit(() -> {
            List<DetectionResult> rows = new SequentialDetectionRunner().run(getApplicationContext(), checks,
                    (n, total, row) -> ui.post(() -> {
                        if (ticket != generation || !visible) return;
                        binding.stageText.setText(prefix + n + " / " + total);
                        binding.progress.setProgress(n);
                        if (!dynamic && session.rows().isEmpty() && filter == binding.filterAll) {
                            preview.add(new ResultItem(row));
                            adapter.submitItems(preview);
                            binding.resultCountLabel.setText(n + " 项");
                        }
                    }));
            ui.post(() -> {
                if (ticket != generation || !visible) return;
                active = null;
                if (rows.size() == checks.size()) {
                    session.accept(rows, dynamic, new SimpleDateFormat("HH:mm:ss", Locale.ROOT).format(new Date()));
                }
                render();
                scheduleRefresh();
            });
        });
    }

    private void render() {
        List<DetectionResult> rows = session.rows();
        binding.scanButton.setEnabled(true);
        binding.exportButton.setEnabled(!rows.isEmpty());
        binding.stageText.setText(rows.isEmpty() ? "检测已中断" : session.stage());
        binding.progress.setProgress(rows.isEmpty() ? 0 : binding.progress.getMax());
        BasicResultInterpreter.Counts counts = BasicResultInterpreter.count(rows);
        DetectionStatus root = BasicResultInterpreter.rootCounts(rows).status();
        binding.rootCoverage.setText(rows.isEmpty() ? getString(R.string.verdict) : BasicResultInterpreter.rootCoverage(rows));
        binding.summaryTitle.setText(BasicResultInterpreter.rootVerdict(rows));
        binding.summaryDetail.setText(getString(R.string.all_counts, counts.describe()));
        binding.verdictIndicator.setBackgroundResource(root == DetectionStatus.RISK ? R.drawable.bg_dot_danger
                : root == DetectionStatus.SUSPICIOUS ? R.drawable.bg_dot_warning
                : root == DetectionStatus.PASS ? R.drawable.bg_dot_success : R.drawable.bg_dot_neutral);
        renderRows();
    }

    private View[] filters() {
        return new View[]{binding.filterAll, binding.filterRoot, binding.filterRisk, binding.filterSuspicious,
                binding.filterIncomplete, binding.filterPass};
    }

    private void renderRows() {
        for (View chip : filters()) {
            chip.setSelected(chip == filter);
            chip.setBackgroundTintList(ColorStateList.valueOf(chip == filter ? getColor(R.color.stroke) : Color.TRANSPARENT));
        }
        List<ListItem> items = new ArrayList<>();
        for (DetectionResult row : session.rows()) {
            if (filter == binding.filterAll || (filter == binding.filterRoot && BasicResultInterpreter.isRootCheck(row.id))
                    || (filter == binding.filterRisk && row.status == DetectionStatus.RISK)
                    || (filter == binding.filterSuspicious && row.status == DetectionStatus.SUSPICIOUS)
                    || (filter == binding.filterIncomplete && row.status.incomplete())
                    || (filter == binding.filterPass && row.status == DetectionStatus.PASS))
                items.add(new ResultItem(row));
        }
        binding.resultCountLabel.setText(items.size() + " 项");
        if (items.isEmpty()) items.add(new SectionItem("没有符合筛选条件的项目", "", R.color.text_secondary));
        adapter.submitItems(items);
    }

    private void exportReport() {
        String body = session.report();
        binding.exportButton.setEnabled(false);
        worker.submit(() -> {
            try {
                File file = ReportRepository.write(getApplicationContext(), body);
                ui.post(() -> {
                    if (isDestroyed()) return;
                    binding.exportButton.setEnabled(active == null);
                    if (visible) ReportRepository.share(this, file);
                });
            } catch (Exception error) {
                ui.post(() -> {
                    if (isDestroyed()) return;
                    binding.exportButton.setEnabled(active == null);
                    Toast.makeText(this, "导出失败 " + error.getMessage(), Toast.LENGTH_LONG).show();
                });
            }
        });
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private void showDetail(DetectionResult result) {
        View content = getLayoutInflater().inflate(R.layout.dialog_detection_detail, null, false);
        TextView eyebrow = content.findViewById(R.id.detailEyebrow);
        TextView title = content.findViewById(R.id.detailTitle);
        TextView status = content.findViewById(R.id.detailStatus);
        TextView rawContent = content.findViewById(R.id.detailRawContent);
        TextView explanation = content.findViewById(R.id.detailExplanation);
        ScrollView scroll = content.findViewById(R.id.detailScroll);
        Button close = content.findViewById(R.id.detailClose);
        eyebrow.setText(result.category);
        title.setText(result.title);
        status.setText(result.status.label);
        status.setTextColor(getColor(result.status == DetectionStatus.RISK ? R.color.danger
                : result.status == DetectionStatus.SUSPICIOUS ? R.color.warning
                : result.status.incomplete() ? R.color.text_secondary : R.color.success));
        rawContent.setText(result.evidence + "\n\n耗时 " + result.durationMs + " ms");
        explanation.setText(result.summary + "\n\n" + result.rule + (result.status.incomplete()
                ? "\n\n该项目未完成，不计入风险或通过。" : "\n\n结果仅覆盖当前应用可见范围。"));
        scroll.getLayoutParams().height = Math.min(getResources().getDisplayMetrics().heightPixels * 65 / 100,
                (int) (640 * getResources().getDisplayMetrics().density));
        AlertDialog dialog = new AlertDialog.Builder(this).setView(content).create();
        close.setOnClickListener(v -> dialog.dismiss());
        dialog.show();
        Window window = dialog.getWindow();
        if (window != null) {
            window.setBackgroundDrawable(new ColorDrawable(Color.TRANSPARENT));
            window.setLayout(Math.min(getResources().getDisplayMetrics().widthPixels - dp(32), dp(720)),
                    ViewGroup.LayoutParams.WRAP_CONTENT);
        }
    }
}
