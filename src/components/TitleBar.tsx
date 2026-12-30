import { ChevronDown, Copy, Minus, RefreshCw, Settings2, Square, X } from 'lucide-react';
import { isTauriRuntime, rpc, type DesktopPlatform } from '../bridge';
import { isLoopbackBaseUrl, presetById } from '../lib';
import { useApp } from '../state';
import { BrandLogo } from './BrandLogo';

interface TitleBarProps {
  platform: DesktopPlatform;
  maximized: boolean;
}

export function TitleBar({ platform, maximized }: TitleBarProps) {
  const source = useApp((s) => s.source);
  const model = useApp((s) => s.model);
  const settings = useApp((s) => s.settings);
  const refreshing = useApp((s) => s.refreshingSource);
  const capturingKeys = useApp((s) => s.capturingKeys);
  const refreshSource = useApp((s) => s.refreshSource);
  const openSettings = useApp((s) => s.openSettings);
  const toast = useApp((s) => s.toast);

  const preset = presetById(model.presetId);
  const inTauri = isTauriRuntime();
  const isMac = platform === 'darwin';
  const showBrand = !isMac;
  const showWinControls = inTauri && !isMac;
  const requiresKey = model.requiresKey ?? !isLoopbackBaseUrl(model.baseUrl);
  const engineReady = Boolean(model.baseUrl.trim() && model.model.trim()) && (!requiresKey || model.hasKey);

  const engineLabel = `${preset.name} · ${model.model || '未选择模型'}`;
  const engineTitle = `${preset.name} · ${model.model || '未选择模型'}${engineReady ? '' : ' · 未配置 API Key'} · 点击配置模型`;

  const handleClose = async () => {
    try {
      await rpc('window.close');
      if (settings.minimizeToTray) {
        toast('窗口已隐藏到系统托盘，后台持续监听微信消息', 'info');
      }
    } catch (e) {
      toast(`窗口操作失败：${String(e)}`, 'error');
    }
  };

  const handleMinimize = () => {
    void rpc('window.minimize').catch((e) => toast(`最小化失败：${String(e)}`, 'error'));
  };

  const handleToggleMaximize = () => {
    void rpc('window.toggleMaximize').catch((e) => toast(`窗口缩放失败：${String(e)}`, 'error'));
  };

  return (
    <header className="titlebar" data-tauri-drag-region>
      <div className="titlebar-left" data-tauri-drag-region>
        {showBrand && (
          <>
            <div className="brand">
              <div className="brand-mark">
                <BrandLogo size={24} />
              </div>
              <span className="brand-name">WeChatMate</span>
            </div>

            <span className="title-divider" />
          </>
        )}

        <button
          type="button"
          className={`live-pill ${source.paused ? 'warn' : source.ok ? 'ok' : 'warn'}`}
          onClick={() => openSettings('source')}
          title={source.paused ? source.pauseReason || '监听已暂停' : '查看微信本地 SQLCipher 只读监听状态'}
        >
          <span className="dot" />
          <span>
            {source.paused
              ? '监听已暂停'
              : source.ok
                ? `微信只读监听中 · ${source.conversationCount} 会话`
                : source.keyState && source.keyState !== 'ready'
                  ? '微信密钥未就绪（点击采集）'
                  : '微信库未就绪'}
          </span>
        </button>
      </div>

      <div className="titlebar-right">
        <button
          type="button"
          className="btn sm"
          disabled={refreshing || capturingKeys}
          onClick={() => void refreshSource()}
          title={capturingKeys ? '正在采集微信密钥，采集完成后可同步' : '立即读取一次本地微信 SQLCipher 解密快照'}
        >
          <RefreshCw size={13} className={refreshing ? 'spin' : ''} />
          {capturingKeys ? '采集中' : refreshing ? '同步中' : '同步微信'}
        </button>

        <button
          type="button"
          className="engine-trigger"
          aria-haspopup="dialog"
          aria-label="AI 引擎与设置"
          title={engineTitle}
          onClick={() => openSettings('providers')}
        >
          <span className={`provider-dot ${engineReady ? 'ok' : 'warn'}`} aria-hidden="true" />
          <span className="engine-trigger-value">{engineLabel}</span>
          <ChevronDown size={13} className="engine-trigger-chev" aria-hidden="true" />
        </button>

        <button
          type="button"
          className="icon-btn title-icon-btn"
          aria-label="AI 引擎与设置"
          title="AI 引擎与设置"
          onClick={() => openSettings()}
        >
          <Settings2 size={15} />
        </button>

        {showWinControls && (
          <div className="win-controls">
            <button type="button" className="win-btn" title="最小化" aria-label="最小化窗口" onClick={handleMinimize}>
              <Minus size={14} />
            </button>
            <button
              type="button"
              className="win-btn"
              title={maximized ? '还原' : '最大化'}
              aria-label={maximized ? '还原窗口' : '最大化窗口'}
              onClick={handleToggleMaximize}
            >
              {maximized ? <Copy size={12} /> : <Square size={12} />}
            </button>
            <button
              type="button"
              className="win-btn close"
              title={settings.minimizeToTray ? '隐藏到系统托盘（后台继续运行）' : '退出程序'}
              aria-label={settings.minimizeToTray ? '隐藏到系统托盘' : '关闭窗口'}
              onClick={() => void handleClose()}
            >
              <X size={14} />
            </button>
          </div>
        )}
      </div>
    </header>
  );
}
