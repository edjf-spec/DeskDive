//! Destructive proposals are held before any desktop input or native launch.
use super::*;

impl ControlConfig {
    /// Apply a more restrictive override before handing the configuration to
    /// the owner. No model update or client envelope can change this floor.
    pub fn restrict_execution_mode(&mut self, proposed: ExecutionMode) {
        if proposed.is_stricter_than(self.execution_mode) {
            self.execution_mode = proposed;
        }
    }
}

pub(super) const INEFFECTIVE_REASON: &str =
    "Paused after three actions without screen or focus progress";

#[derive(Default)]
pub(super) struct ProgressGuard {
    ineffective: u8,
    pending: Option<(bool, Observation)>,
}

pub(super) enum ActionProgress {
    Compared(bool),
    AwaitingCapture {
        is_move: bool,
        before: Box<Observation>,
    },
}

impl ProgressGuard {
    pub fn can_defer(&self) -> bool {
        self.ineffective < 2 && self.pending.is_none()
    }

    pub fn awaiting_capture(&self) -> bool {
        self.pending.is_some()
    }

    /// Returns true when this frame settled a deferred action.
    pub fn captured(&mut self, frame: &Observation) -> bool {
        if self
            .pending
            .as_ref()
            .is_some_and(|(_, before)| before.observation_id != frame.observation_id)
            && let Some((is_move, before)) = self.pending.take()
        {
            // Only the first two samples may wait for the next capture.
            self.record(ActionProgress::Compared(progressed_for(
                is_move, &before, frame,
            )));
            return true;
        }
        false
    }

    pub fn observe(&mut self, before: &Observation, after: &Observation) {
        if self.ineffective > 0 && progressed(before, after) {
            self.ineffective = 0;
        }
    }

    pub fn record(&mut self, sample: ActionProgress) -> bool {
        let progress = match sample {
            ActionProgress::Compared(value) => value,
            ActionProgress::AwaitingCapture { is_move, before } => {
                self.pending = Some((is_move, *before));
                return false;
            }
        };
        self.ineffective = if progress {
            0
        } else {
            self.ineffective.saturating_add(1)
        };
        self.ineffective >= 3
    }
}

pub(super) fn progressed_for(is_move: bool, before: &Observation, after: &Observation) -> bool {
    if is_move
        && let (Some(prev), Some(next)) = (before.pointer, after.pointer)
        && (prev.point.x - next.point.x).hypot(prev.point.y - next.point.y) > 1e-3
    {
        return true;
    }
    progressed(before, after)
}

pub(super) fn progressed(before: &Observation, after: &Observation) -> bool {
    use crate::frame::{FrameGate, OsDelta, RoiComparison};
    // FrameGate owns the 256x160 signatures. Check actual pixels as well:
    // a caret can change a bin, and a small edit can vanish in its average.
    let mut frames = FrameGate::default();
    frames.observe(before);
    frames.mark_sent(before.observation_id);
    let delta = frames.observe(after);
    delta.os_delta != OsDelta::default()
        || before.monitors != after.monitors
        || matches!(
            frames.compare_roi(before, after, delta.dirty_rect.unwrap_or(before.bounds)),
            RoiComparison::MeaningfulChange
        )
}

const REPEAT_ACTION_LIMIT: usize = 4;
const REPEAT_CLICK_TOLERANCE: f64 = 0.008 + 1e-9;

#[derive(Default)]
pub(super) struct RepeatGuard {
    last: Option<Update>,
    streak: usize,
}

impl RepeatGuard {
    pub(super) fn blocks(&mut self, update: &Update) -> bool {
        if self
            .last
            .as_ref()
            .is_some_and(|last| identical(last, update))
        {
            self.streak = self.streak.saturating_add(1);
        } else {
            self.streak = 1;
        }
        self.last = Some(update.clone());
        self.streak >= REPEAT_ACTION_LIMIT
    }

    pub(super) fn reset(&mut self) {
        *self = Self::default();
    }
}

fn identical(a: &Update, b: &Update) -> bool {
    match (a, b) {
        (
            Update::Ready(Action::Click {
                target: Target::Point(a),
                button: a_button,
                count: a_count,
            }),
            Update::Ready(Action::Click {
                target: Target::Point(b),
                button: b_button,
                count: b_count,
            }),
        ) => {
            a_button == b_button
                && a_count == b_count
                && (a.x - b.x).abs() <= REPEAT_CLICK_TOLERANCE
                && (a.y - b.y).abs() <= REPEAT_CLICK_TOLERANCE
        }
        _ => a == b,
    }
}

/// Local control verbs are never forwarded as remote prompts. Authority for
/// the memory store still comes exclusively from the stamped ingress origin.
pub(super) fn local_command(text: &str) -> bool {
    let mut words = text.split_whitespace();
    let Some(verb) = words.next() else {
        return false;
    };
    match verb
        .trim_start_matches('/')
        .trim_end_matches(':')
        .to_ascii_lowercase()
        .as_str()
    {
        "remember" | "reset_session" | "resetsession" | "reset-session" | "reset_safety" => true,
        "reset" => words
            .next()
            .is_some_and(|s| s.eq_ignore_ascii_case("session") || s.eq_ignore_ascii_case("safety")),
        "write" | "append" => words
            .next()
            .is_some_and(|s| s.eq_ignore_ascii_case("memory.md")),
        _ => false,
    }
}

fn trava_shell_simples(word: &str) -> bool {
    matches!(
        word,
        "rm" | "rmdir"
            | "del"
            | "erase"
            | "shred"
            | "unlink"
            | "mkfs"
            | "dd"
            | "wipefs"
            | "truncate"
            | "chmod"
            | "chown"
            | "chgrp"
            | "setfacl"
            | "remove-item"
            | "diskpart"
            | "icacls"
            | "revoke"
            | "grant"
            | "format"
            | "format-volume"
            | "clear-disk"
            | "initialize-disk"
            | "remove-partition"
            | "shutdown"
            | "restart-computer"
            | "stop-computer"
            | "bcdedit"
            | "vssadmin"
            | "cipher"
            | "takeown"
            | "rd"
            | "remove-localuser"
            | "remove-aduser"
            | "remove-computer"
            | "set-mppreference"
    )
}

fn trava_shell(text: &str) -> bool {
    let lowered = text.to_ascii_lowercase();
    let words: Vec<&str> = lowered
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .collect();
    if words.iter().any(|word| trava_shell_simples(word)) {
        return true;
    }
    // Comandos genéricos que só travam em pares destrutivos.
    if words.contains(&"reg") && lowered.contains("delete") {
        return true;
    }
    if words.contains(&"net") && (lowered.contains("/delete") || lowered.contains(" user ")) {
        return true;
    }
    if words.contains(&"netsh") && lowered.contains("advfirewall") && lowered.contains("off") {
        return true;
    }
    if words.contains(&"wmic") && lowered.contains("delete") {
        return true;
    }
    false
}

pub(super) fn trava_rotulo(label: &str) -> bool {
    // These labels are often embedded in unsegmented button text.
    if [
        "删除", "刪除", "移除", "清空", "支付", "付款", "转账", "轉帳", "发送", "發送", "确认",
        "確認", "提交", "覆盖", "覆蓋", "购买", "購買", "授权", "授權", "削除", "送信", "支払",
        "購入", "삭제", "전송", "결제",
    ]
    .iter()
    .any(|word| label.contains(word))
    {
        return true;
    }
    let lowered = label.to_lowercase();
    if [
        "não salvar",
        "nao salvar",
        "don't save",
        "dont save",
        "sair da conta",
        "remover conta",
        "excluir conta",
        "sair do domínio",
        "sair do dominio",
        "desativar antivírus",
        "desativar antivirus",
        "desativar firewall",
        "desativar o firewall",
        "proteção em tempo real",
        "protecao em tempo real",
        "real-time protection",
        "finalizar pedido",
        "finalizar compra",
        "formatar disco",
        "formatar unidade",
        "format disk",
        "format drive",
        "restaurar sistema",
        "restaurar padrões",
        "restaurar padroes",
        "restaurar configurações",
        "restaurar configuracoes",
        "restauração do sistema",
        "system restore",
        "restore defaults",
        "alterar senha",
        "remover senha",
        "redefinir senha",
        "change password",
        "remove password",
        "reset password",
        "redefinir este pc",
        "reset this pc",
        "desligar antivírus",
        "desligar antivirus",
        "desligar firewall",
        "desligar o firewall",
        "reiniciar agora",
        "reiniciar o computador",
        "reiniciar o pc",
        "restart now",
    ]
    .iter()
    .any(|phrase| lowered.contains(phrase))
    {
        return true;
    }
    lowered
        .split(|c: char| !c.is_alphanumeric() || matches!(c, '\u{3400}'..='\u{9fff}'))
        .any(|word| {
            matches!(
                word,
                "delete"
                    | "eliminar"
                    | "borrar"
                    | "supprimer"
                    | "effacer"
                    | "envoyer"
                    | "payer"
                    | "acheter"
                    | "löschen"
                    | "senden"
                    | "bezahlen"
                    | "kaufen"
                    | "excluir"
                    | "exclua"
                    | "apagar"
                    | "esvaziar"
                    | "particionar"
                    | "redefinir"
                    | "pagar"
                    | "pague"
                    | "pix"
                    | "transferir"
                    | "transferência"
                    | "transferencia"
                    | "comprar"
                    | "enviar"
                    | "publicar"
                    | "compartilhar"
                    | "share"
                    | "desligar"
                    | "shutdown"
                    | "удалить"
                    | "отправить"
                    | "оплатить"
                    | "remove"
                    | "trash"
                    | "erase"
                    | "send"
                    | "purchase"
                    | "buy"
                    | "pay"
                    | "checkout"
                    | "publish"
                    | "grant"
                    | "revoke"
                    | "filedelete"
                    | "externalsend"
            )
        })
}

/// Whether an update acts on the desktop (moves or clicks the pointer, presses
/// keys, types, opens or focuses things) as opposed to looking at it, drawing on
/// the HUD or stopping. Matched exhaustively, so a new kind of update has to be
/// placed on one side or the other.
pub(super) fn acts_on_desktop(update: &Update) -> bool {
    match update {
        Update::SemanticAction { .. } | Update::Block(_) => true,
        Update::Ready(action) => match action {
            Action::Move { .. }
            | Action::Click { .. }
            | Action::Drag { .. }
            | Action::Scroll { .. }
            | Action::Key { .. }
            | Action::Text(_) => true,
            Action::Inspect { .. }
            | Action::Wait(_)
            | Action::Stop
            | Action::Circle { .. }
            | Action::Box { .. }
            | Action::Arrow { .. }
            | Action::Label { .. }
            | Action::Clear => false,
        },
        Update::Begin(_) | Update::Delta(_) | Update::Cancelled(_) | Update::SceneDelta { .. } => {
            false
        }
    }
}

pub(super) fn single_backspace(update: &Update) -> bool {
    matches!(update, Update::Ready(Action::Key { chord }) if matches!(chord.as_slice(), [key] if key.eq_ignore_ascii_case("backspace")))
}

pub(super) fn editable(observation: &Observation) -> bool {
    observation
        .active_window
        .as_ref()
        .and_then(|window| window.editable)
        == Some(true)
}

fn shell(text: &str) -> bool {
    text.to_ascii_lowercase()
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '-')
        .any(|word| {
            matches!(
                word,
                "rm" | "rmdir"
                    | "del"
                    | "erase"
                    | "shred"
                    | "unlink"
                    | "mkfs"
                    | "dd"
                    | "wipefs"
                    | "truncate"
                    | "chmod"
                    | "chown"
                    | "chgrp"
                    | "setfacl"
                    | "remove-item"
                    | "diskpart"
                    | "icacls"
                    | "revoke"
                    | "grant"
            )
        })
}

pub(super) fn destructive(label: &str) -> bool {
    // These labels are often embedded in unsegmented button text.
    if [
        "删除", "刪除", "移除", "清空", "支付", "付款", "转账", "轉帳", "发送", "發送", "确认",
        "確認", "提交", "覆盖", "覆蓋", "购买", "購買", "授权", "授權", "削除", "送信", "支払",
        "購入", "삭제", "전송", "결제",
    ]
    .iter()
    .any(|word| label.contains(word))
    {
        return true;
    }
    label
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric() || matches!(c, '\u{3400}'..='\u{9fff}'))
        .any(|word| {
            matches!(
                word,
                "delete"
                    | "eliminar"
                    | "borrar"
                    | "enviar"
                    | "pagar"
                    | "comprar"
                    | "supprimer"
                    | "effacer"
                    | "envoyer"
                    | "payer"
                    | "acheter"
                    | "löschen"
                    | "senden"
                    | "bezahlen"
                    | "kaufen"
                    | "excluir"
                    | "apagar"
                    | "удалить"
                    | "отправить"
                    | "оплатить"
                    | "очистить"
                    | "купить"
                    | "подтвердить"
                    | "разрешить"
                    | "перевести"
                    | "опубликовать"
                    | "перезаписать"
                    | "remove"
                    | "trash"
                    | "erase"
                    | "send"
                    | "submit"
                    | "purchase"
                    | "buy"
                    | "pay"
                    | "checkout"
                    | "publish"
                    | "grant"
                    | "revoke"
                    | "permissions"
                    | "permission"
                    | "approve"
                    | "allow"
                    | "filedelete"
                    | "externalsend"
                    | "terminalexec"
                    | "exec"
                    | "execute"
                    | "shell"
                    | "terminal"
            )
        })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Effect {
    ReadOnly,
    DesktopInput,
    StillExport,
}

pub(super) fn effect(update: &Update) -> Effect {
    match update {
        Update::StillExport => Effect::StillExport,
        Update::SemanticAction { .. } | Update::Block(_) => Effect::DesktopInput,
        Update::Ready(action) => match action {
            Action::Move { .. }
            | Action::Click { .. }
            | Action::Drag { .. }
            | Action::Scroll { .. }
            | Action::Key { .. }
            | Action::Text(_) => Effect::DesktopInput,
            Action::Inspect { .. }
            | Action::Wait(_)
            | Action::Stop
            | Action::Circle { .. }
            | Action::Box { .. }
            | Action::Arrow { .. }
            | Action::Label { .. }
            | Action::Clear => Effect::ReadOnly,
        },
        Update::Begin(_) | Update::Delta(_) | Update::Cancelled(_) | Update::SceneDelta { .. } => {
            Effect::ReadOnly
        }
    }
}

pub(super) fn single_backspace(update: &Update) -> bool {
    matches!(update, Update::Ready(Action::Key { chord }) if matches!(chord.as_slice(), [key] if key.eq_ignore_ascii_case("backspace")))
}

fn printable(key: &str) -> bool {
    key.eq_ignore_ascii_case("space")
        || (key.chars().count() == 1 && !key.starts_with(char::is_control))
}

fn command_modifier(key: &str) -> bool {
    matches!(
        key.to_ascii_lowercase().as_str(),
        "cmd" | "command" | "meta" | "super" | "win"
    )
}

pub(super) fn protected_entry(update: &Update) -> bool {
    match update {
        Update::Ready(Action::Text(_)) => true,
        Update::SemanticAction { intent, .. } => intent.eq_ignore_ascii_case("clipboard_paste"),
        Update::Ready(Action::Key { chord }) => {
            let command = chord
                .iter()
                .position(|key| command_modifier(key))
                .unwrap_or(chord.len());
            chord[..command].iter().any(|key| printable(key))
                || chord[command..]
                    .iter()
                    .any(|key| key.eq_ignore_ascii_case("v"))
        }
        _ => false,
    }
}

pub(super) fn editable(observation: &Observation) -> bool {
    observation
        .active_window
        .as_ref()
        .and_then(|window| window.editable)
        == Some(true)
}

fn has_control_key(text: &str) -> bool {
    text.contains(['\r', '\n', '\x08', '\x7f'])
}

pub(super) fn requires_review(update: &Update) -> bool {
    if super::aprovacao::modo_infoservice() {
        return trava(update);
    }
    match update {
        Update::Ready(Action::Key { chord }) => {
            let chord = chord.join("+").to_ascii_lowercase();
            let keys = chord
                .split(['+', ' '])
                .filter(|s| !s.is_empty())
                .collect::<Vec<_>>();
            let command = keys.iter().any(|key| {
                matches!(
                    *key,
                    "ctrl" | "control" | "cmd" | "meta" | "command" | "super" | "win"
                )
            });
            keys.iter().any(|key| {
                matches!(
                    *key,
                    "delete" | "del" | "backspace" | "enter" | "return" | "kp_enter"
                ) || (command && matches!(*key, "w" | "q"))
                    || (keys.contains(&"alt") && *key == "f4")
            })
        }
        Update::Ready(Action::Text(text)) => shell(text) || has_control_key(text),
        Update::Ready(
            Action::Click {
                target: Target::Query(label),
                ..
            }
            | Action::Drag {
                to: Target::Query(label),
                ..
            },
        ) => destructive(label),
        Update::SemanticAction {
            intent,
            target,
            expected_effect,
        } => {
            destructive(intent)
                || shell(intent)
                || shell(target)
                || destructive(target)
                || destructive(expected_effect)
                || (intent.eq_ignore_ascii_case("clipboard_paste") && has_control_key(target))
        }
        Update::Block(block) => block
            .steps()
            .iter()
            .any(|step| requires_review(&Update::Ready(step.clone().into()))),
        _ => false,
    }
}

fn has_control_key(text: &str) -> bool {
    text.contains(['\r', '\n', '\x08', '\x7f'])
}

pub(super) fn trava(update: &Update) -> bool {
    match update {
        Update::Ready(Action::Key { chord }) => {
            let chord = chord.join("+").to_ascii_lowercase();
            let keys: Vec<&str> = chord
                .split(['+', ' '])
                .filter(|s| !s.is_empty())
                .collect();
            let has_shift = keys.iter().any(|k| *k == "shift");
            let has_ctrl = keys.iter().any(|k| matches!(*k, "ctrl" | "control"));
            let has_alt = keys.iter().any(|k| *k == "alt");
            let has_win = keys.iter().any(|k| matches!(*k, "win" | "super"));
            let del = keys.iter().any(|k| matches!(*k, "delete" | "del"));
            if has_win && keys.iter().any(|k| *k == "l") {
                return false;
            }
            if has_shift && del {
                return true;
            }
            if has_ctrl && has_alt && del {
                return true;
            }
            false
        }
        Update::Ready(Action::Text(text)) => trava_shell(text),
        Update::Ready(
            Action::Click {
                target: Target::Query(label),
                ..
            }
            | Action::Drag {
                to: Target::Query(label),
                ..
            },
        ) => trava_rotulo(label),
        Update::SemanticAction {
            intent,
            target,
            expected_effect,
        } => {
            trava_rotulo(intent)
                || trava_shell(intent)
                || trava_shell(target)
                || trava_rotulo(target)
                || trava_rotulo(expected_effect)
                || (intent.eq_ignore_ascii_case("clipboard_paste") && has_control_key(target))
        }
        Update::Block(block) => block
            .steps()
            .iter()
            .any(|step| trava(&Update::Ready(step.clone().into()))),
        _ => false,
    }
}

/// #694: barreira de terminal. Texto/tecla nunca vão para console, PowerShell, cmd ou
/// Terminal; na caixa Executar só o nome de um programa permitido (+ Enter/Esc/Backspace).
/// Devolve o motivo da recusa; None = pode seguir para a trava.
pub(super) fn barreira_terminal(classe: &str, titulo: &str, update: &Update) -> Option<String> {
    let passos: Vec<Action> = match update {
        Update::Ready(action) => vec![action.clone()],
        Update::Block(block) => block.steps().iter().map(|s| s.clone().into()).collect(),
        _ => return None,
    };
    let passos: Vec<&Action> = passos
        .iter()
        .filter(|a| matches!(a, Action::Text(_) | Action::Key { .. }))
        .collect();
    if passos.is_empty() {
        return None;
    }
    let t = titulo.to_lowercase();
    let terminal = matches!(
        classe,
        "ConsoleWindowClass" | "CASCADIA_HOSTING_WINDOW_CLASS" | "PseudoConsoleWindow" | "VirtualConsoleClass" | "mintty"
    ) || ["powershell", "prompt de comando", "command prompt", "cmd.exe", "pwsh", "windows terminal", "administrador: ", "administrator: "]
        .iter()
        .any(|p| t.contains(p));
    if terminal {
        let so_area_de_trabalho = passos.iter().all(|a| {
            matches!(a, Action::Key { chord } if chord.len() == 2
                && matches!(chord[0].to_ascii_lowercase().as_str(), "win" | "super")
                && chord[1].eq_ignore_ascii_case("d"))
        });
        if so_area_de_trabalho {
            return None;
        }
        return Some(format!(
            "BARREIRA DE TERMINAL: a janela em primeiro plano é um terminal (\"{titulo}\" | {classe}); texto e teclas não vão para cmd/PowerShell/Terminal pelo DeskDive. Comando é pelo WinRM."
        ));
    }
    let executar = classe == "#32770" && matches!(t.trim(), "executar" | "run");
    if executar {
        for a in passos {
            let ok = match a {
                Action::Text(texto) => programa_permitido(texto),
                Action::Key { chord } => {
                    let c: Vec<String> = chord.iter().map(|k| k.to_ascii_lowercase()).collect();
                    matches!(
                        c.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),
                        ["enter"] | ["return"] | ["escape"] | ["esc"] | ["backspace"] | ["ctrl", "a"] | ["control", "a"]
                    )
                }
                _ => true,
            };
            if !ok {
                return Some(
                    "BARREIRA DO EXECUTAR: na caixa Executar só vai o nome de um programa permitido (notepad, calc, mspaint, explorer, control, ms-settings:) e Enter/Esc/Backspace/Ctrl+A.".to_string(),
                );
            }
        }
    }
    None
}

/// Programa que pode ser aberto pela caixa Executar (sem argumentos, salvo notepad <arquivo .txt>).
fn programa_permitido(texto: &str) -> bool {
    let t = texto.trim_end_matches(['\r', '\n']).trim();
    let baixo = t.to_lowercase();
    if matches!(
        baixo.as_str(),
        "notepad" | "notepad.exe" | "calc" | "calc.exe" | "mspaint" | "mspaint.exe" | "explorer" | "explorer.exe" | "control" | "control.exe"
    ) {
        return true;
    }
    if let Some(resto) = baixo.strip_prefix("ms-settings:") {
        return resto.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
    }
    if let Some(arq) = t.strip_prefix("notepad ").or_else(|| t.strip_prefix("notepad.exe ")) {
        let b = arq.as_bytes();
        return b.len() > 7
            && b[0].is_ascii_alphabetic()
            && arq.get(1..3) == Some(":\\")
            && arq.to_lowercase().ends_with(".txt")
            && !arq.contains(['&', '|', '<', '>', '^', '%', '"', '\'', ';', '\r', '\n', '`', '$', '(', ')']);
    }
    false
}

pub(super) fn summary(update: &Update) -> String {
    let detail = match update {
        Update::Block(block) => format!("Run {} steps", block.steps().len()),
        Update::Ready(Action::Key { chord }) => chord.join("+"),
        Update::Ready(Action::Wait(delay)) => format!("Wait {} ms", delay.as_millis()),
        Update::Ready(Action::Text(text)) => format!("Type {text}"),
        Update::Ready(Action::Click {
            target: Target::Query(label),
            ..
        }) => format!("Click {label}"),
        Update::Ready(Action::Drag {
            to: Target::Query(label),
            ..
        }) => format!("Drag to {label}"),
        Update::SemanticAction {
            expected_effect, ..
        } if destructive(expected_effect) => expected_effect.clone(),
        Update::SemanticAction { intent, target, .. } => format!("{intent} {target}"),
        _ => crate::ui_copy::STATUS_REVIEWING.to_owned(),
    };
    detail.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub(super) fn details(
    update: &Update,
    application: Option<String>,
) -> Arc<crate::overlay::ReviewDetails> {
    use crate::overlay::{ReviewAction, ReviewDetails};
    if application.is_some() {
        // Show the operation and its extent without echoing private input.
        let action = match update {
            Update::Ready(Action::Text(text)) => ReviewAction::Text {
                characters: text.chars().count(),
            },
            Update::SemanticAction { target, .. } => ReviewAction::Paste {
                characters: (!target.is_empty()).then(|| target.chars().count()),
            },
            Update::Ready(Action::Key { chord }) if chord.iter().all(|key| printable(key)) => {
                ReviewAction::Text {
                    characters: chord.len(),
                }
            }
            Update::Ready(Action::Key { chord }) => {
                let mut chord = chord.clone();
                for key in chord.iter_mut().take_while(|key| !command_modifier(key)) {
                    if printable(key) {
                        *key = "*".into();
                    }
                }
                ReviewAction::Key { chord }
            }
            _ => unreachable!("only protected entry can have an unknown focus"),
        };
        return Arc::new(ReviewDetails {
            action,
            target: None,
            application,
            display: None,
            effect: None,
        });
    }
    let target_text = |t: &Target| match t {
        Target::Query(q) => Some(q.trim().to_owned()).filter(|s| !s.is_empty()),
        Target::Point(p) => Some(format!("{:.0}%, {:.0}%", p.x * 100., p.y * 100.)),
    };
    let d = match update {
        Update::StillExport => ReviewDetails {
            action: ReviewAction::StillExport,
            target: None,
            application: None,
            display: None,
            effect: None,
        },
        Update::Block(block) => ReviewDetails {
            action: ReviewAction::Block {
                steps: block.steps().len(),
            },
            target: None,
            application: None,
            display: None,
            effect: None,
        },
        Update::Ready(Action::Move { target }) => ReviewDetails {
            action: ReviewAction::Move,
            target: target_text(target),
            application: None,
            display: None,
            effect: None,
        },
        Update::Ready(Action::Click {
            target,
            button,
            count,
        }) => ReviewDetails {
            action: ReviewAction::Click {
                button: *button,
                count: *count,
            },
            target: target_text(target),
            application: None,
            display: None,
            effect: None,
        },
        Update::Ready(Action::Drag { from, to }) => ReviewDetails {
            action: ReviewAction::Drag,
            target: target_text(from)
                .zip(target_text(to))
                .map(|(a, b)| format!("{a} -> {b}")),
            application: None,
            display: None,
            effect: None,
        },
        Update::Ready(Action::Scroll { target, delta }) => ReviewDetails {
            action: ReviewAction::Scroll { delta: *delta },
            target: target_text(target),
            application: None,
            display: None,
            effect: None,
        },
        Update::Ready(Action::Key { chord }) => ReviewDetails {
            action: ReviewAction::Key {
                chord: chord.clone(),
            },
            target: None,
            application: None,
            display: None,
            effect: None,
        },
        Update::Ready(Action::Text(text)) => ReviewDetails {
            action: ReviewAction::Text {
                characters: text.chars().count(),
            },
            target: Some(text.split_whitespace().collect::<Vec<_>>().join(" "))
                .filter(|s| !s.is_empty()),
            application: None,
            display: None,
            effect: None,
        },
        Update::Ready(Action::Wait(delay)) => ReviewDetails {
            action: ReviewAction::Wait {
                ms: delay.as_millis() as u64,
            },
            target: None,
            application: None,
            display: None,
            effect: None,
        },
        Update::SemanticAction {
            intent,
            target,
            expected_effect,
        } => {
            let action = match intent.to_ascii_lowercase().as_str() {
                "clipboard_paste" | "paste" => ReviewAction::Paste { characters: None },
                "launch_app" | "launch" => ReviewAction::LaunchApp,
                "open_url" => ReviewAction::OpenUrl,
                "focus_window" | "focus" => ReviewAction::FocusWindow,
                _ => ReviewAction::Click {
                    button: crate::desktop::MouseButton::Left,
                    count: 1,
                },
            };
            ReviewDetails {
                action,
                target: Some(target.trim().to_owned()).filter(|s| !s.is_empty()),
                application: None,
                display: None,
                effect: Some(expected_effect.trim().to_owned()).filter(|s| !s.is_empty()),
            }
        }
        _ => ReviewDetails {
            action: ReviewAction::Click {
                button: crate::desktop::MouseButton::Left,
                count: 1,
            },
            target: Some(summary(update)),
            application: None,
            display: None,
            effect: None,
        },
    };
    std::sync::Arc::new(d)
}

pub(super) fn on_display(
    action: &ResolvedAction,
    monitors: &[crate::desktop::MonitorInfo],
) -> bool {
    let inside = |(x, y)| {
        action.bounds.contains(x, y)
            && (monitors.is_empty() || monitors.iter().any(|m| m.bounds.contains(x, y)))
    };
    match action.step {
        ResolvedStep::Click { target, .. }
        | ResolvedStep::Scroll { target, .. }
        | ResolvedStep::Move(target) => inside(target.point),
        ResolvedStep::Drag { from, to } => inside(from.point) && inside(to.point),
        _ => true,
    }
}

fn display_scale(frame: &Observation, roi: Rect) -> Option<f64> {
    let right = roi.x.checked_add_unsigned(roi.width.checked_sub(1)?)?;
    let bottom = roi.y.checked_add_unsigned(roi.height.checked_sub(1)?)?;
    frame
        .monitors
        .iter()
        .find(|m| m.bounds.contains(roi.x, roi.y) && m.bounds.contains(right, bottom))
        .map(|m| m.scale_factor)
}

// FrameGate identifies a single stroke but doesn't expose its extent. Keep
// the two-pixel limit unless the whole stroke belongs to one native 2x display.
fn caret_fits(before: &Observation, after: &Observation, roi: Rect, allow_retina: bool) -> bool {
    let bounds = before.bounds;
    let native = allow_retina && before.frame.dimensions() == (bounds.width, bounds.height);
    if native && display_scale(before, roi) == Some(2.0) {
        return true;
    }
    let Some((x, y, width, height)) = crate::frame::frame_roi(before, roi) else {
        return false;
    };
    let (mut left, mut top, mut right, mut bottom) = (x + width, y + height, x, y);
    for row in y..y + height {
        for col in x..x + width {
            let a = before.frame.get_pixel(col, row);
            let b = after.frame.get_pixel(col, row);
            if (0..3).any(|c| a[c].abs_diff(b[c]) > 3) {
                left = left.min(col);
                top = top.min(row);
                right = right.max(col);
                bottom = row;
            }
        }
    }
    if right - left < 2 {
        return true;
    }
    let (Some(x), Some(y)) = (
        bounds.x.checked_add_unsigned(left),
        bounds.y.checked_add_unsigned(top),
    ) else {
        return false;
    };
    native
        && display_scale(
            before,
            Rect {
                x,
                y,
                width: right - left + 1,
                height: bottom - top + 1,
            },
        ) == Some(2.0)
}

// The human pointer can move independently of the target during confirmation.
pub(super) fn recheck(
    before: &Observation,
    after: &Observation,
    pin: &ResolvedAction,
) -> Result<(), ReviewRejection> {
    use crate::frame::{FrameGate, RoiComparison};
    if before.bounds != after.bounds
        || before.bounds != pin.bounds
        || before.monitors != after.monitors
        || before.frame.dimensions() != after.frame.dimensions()
        || !on_display(pin, &after.monitors)
    {
        return Err(ReviewRejection::DisplayChanged);
    }
    if before.active_window != after.active_window {
        return Err(ReviewRejection::FocusChanged);
    }
    // A passive sample or a collapsed raster cannot establish the reviewed
    // location, even if both buffers are byte-for-byte equal.
    let (width, height) = before.frame.dimensions();
    if pin.observation_id != before.observation_id
        || before.observation_id == 0
        || after.observation_id == 0
        || width < before.bounds.width.min(2)
        || height < before.bounds.height.min(2)
    {
        return Err(ReviewRejection::EvidenceUnavailable);
    }
    if before.frame == after.frame {
        return Ok(());
    }
    // A stroke over a pin could be a changed glyph. Check each endpoint
    // independently, even when its box coincides with the focused window.
    let frames = FrameGate::default();
    let check_target = |target: ResolvedTarget| {
        let roi = target
            .bounds
            .or_else(|| motion::target_roi(before.bounds, target, None))
            .ok_or(ReviewRejection::EvidenceUnavailable)?;
        match frames.compare_roi(before, after, roi) {
            RoiComparison::Unchanged => Ok(()),
            RoiComparison::Inconclusive => Err(ReviewRejection::EvidenceUnavailable),
            _ => Err(ReviewRejection::TargetChanged),
        }
    };
    let allow_retina = match &pin.step {
        ResolvedStep::Move(target)
        | ResolvedStep::Click { target, .. }
        | ResolvedStep::Scroll { target, .. } => {
            check_target(*target)?;
            true
        }
        ResolvedStep::Drag { from, to } => {
            check_target(*from)?;
            check_target(*to)?;
            true
        }
        // Without a spatial pin, the wider caret exception is specific to
        // plain Enter. It must not extend to destructive key combinations.
        ResolvedStep::Key { chord } => matches!(chord.as_slice(), [key]
            if matches!(key.to_ascii_lowercase().as_str(), "enter" | "return" | "kp_enter")),
        _ => false,
    };
    // Quartz projects a spanning window using one display's scale, which
    // can omit content on the far side. Use the full capture when uncertain.
    let roi = before
        .active_window
        .as_ref()
        .and_then(|w| w.bounds)
        .filter(|r| {
            display_scale(before, *r).is_some() && crate::frame::frame_roi(before, *r).is_some()
        })
        .unwrap_or(before.bounds);
    match frames.compare_roi(before, after, roi) {
        RoiComparison::Unchanged => Ok(()),
        RoiComparison::CursorFlickerOnly if caret_fits(before, after, roi, allow_retina) => Ok(()),
        RoiComparison::Inconclusive => Err(ReviewRejection::EvidenceUnavailable),
        _ => Err(ReviewRejection::TargetChanged),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obs_with(frame: image::RgbaImage) -> Observation {
        Observation {
            observation_id: 1,
            captured_at: Instant::now(),
            bounds: Rect {
                x: 0,
                y: 0,
                width: frame.width(),
                height: frame.height(),
            },
            frame: Arc::new(frame),
            monitors: vec![],
            active_window: None,
            pointer: None,
        }
    }

    #[test]
    fn recheck_ignores_isolated_vertical_caret_blink_but_blocks_other_edits() {
        let base = image::RgbaImage::from_pixel(64, 48, image::Rgba([10, 10, 10, 255]));
        let before = obs_with(base.clone());

        let pin = ResolvedAction {
            observation_id: before.observation_id,
            bounds: before.bounds,
            step: ResolvedStep::Text("x".into()),
        };
        let mut caret = base.clone();
        for y in 10..26 {
            caret.put_pixel(20, y, image::Rgba([240, 240, 240, 255]));
        }
        assert_eq!(recheck(&before, &obs_with(caret), &pin), Ok(()));

        let mut dot = base.clone();
        dot.put_pixel(20, 10, image::Rgba([240, 240, 240, 255]));
        assert!(matches!(
            recheck(&before, &obs_with(dot), &pin),
            Err(ReviewRejection::TargetChanged)
        ));

        let mut wide = base;
        for y in 10..26 {
            for x in 20..23 {
                wide.put_pixel(x, y, image::Rgba([240, 240, 240, 255]));
            }
        }
        assert!(matches!(
            recheck(&before, &obs_with(wide), &pin),
            Err(ReviewRejection::TargetChanged)
        ));
    }

    #[test]
    fn progress_counts_a_dot_edit_but_not_a_caret_blink() {
        // The progress guard trusts compare_roi: a 4x4 dot appearing is real
        // progress, a blinking caret is not, and a disconnected glyph edit
        // (dot over stem, like a typed i) is progress too.
        let base = image::RgbaImage::from_pixel(200, 200, image::Rgba([10, 10, 10, 255]));
        let before = obs_with(base.clone());
        let paint = |blocks: &[(u32, u32, u32, u32)]| {
            let mut frame = base.clone();
            for &(x, y, w, h) in blocks {
                for row in y..y + h {
                    for col in x..x + w {
                        frame.put_pixel(col, row, image::Rgba([240, 240, 240, 255]));
                    }
                }
            }
            obs_with(frame)
        };
        assert!(progressed(&before, &paint(&[(50, 40, 4, 4)])));
        assert!(progressed(
            &before,
            &paint(&[(50, 40, 2, 2), (50, 44, 2, 10)])
        ));
        assert!(!progressed(&before, &paint(&[(50, 40, 2, 16)])));
    }

    fn click(x: f64, y: f64, button: MouseButton, count: u8) -> Update {
        Update::Ready(Action::Click {
            target: Target::Point(NormPoint { x, y }),
            button,
            count,
        })
    }

    #[test]
    fn neighboring_point_clicks_keep_the_streak_even_after_a_block() {
        let mut guard = RepeatGuard::default();
        for step in 0..5 {
            let offset = f64::from(step) * 0.004;
            let update = click(0.25 + offset, 0.5 - offset, MouseButton::Left, 1);
            assert_eq!(guard.blocks(&update), step >= 3);
        }

        let mut boundary = RepeatGuard::default();
        for step in 0..4 {
            let x = if step < 3 { 0.25 } else { 0.258 };
            assert_eq!(
                boundary.blocks(&click(x, 0.5, MouseButton::Left, 1)),
                step == 3
            );
        }
    }

    #[test]
    fn either_axis_button_or_count_can_break_a_point_click_streak() {
        let original = click(0.25, 0.5, MouseButton::Left, 1);
        for different in [
            click(0.259, 0.5, MouseButton::Left, 1),
            click(0.25, 0.509, MouseButton::Left, 1),
            click(0.25, 0.5, MouseButton::Right, 1),
            click(0.25, 0.5, MouseButton::Left, 2),
        ] {
            let mut guard = RepeatGuard::default();
            for _ in 0..3 {
                assert!(!guard.blocks(&original));
            }
            assert!(!guard.blocks(&different));
            assert!(!guard.blocks(&original));
        }
    }

    fn key(keys: &[&str]) -> Update {
        Update::Ready(Action::Key {
            chord: keys.iter().map(|s| s.to_string()).collect(),
        })
    }

    fn text(s: &str) -> Update {
        Update::Ready(Action::Text(s.to_string()))
    }

    fn query_click(label: &str) -> Update {
        Update::Ready(Action::Click {
            target: Target::Query(label.to_string()),
            button: MouseButton::Left,
            count: 1,
        })
    }

    #[test]
    fn trava_so_bloqueia_o_destrutivo() {
        // Livres.
        assert!(!trava(&key(&["enter"])));
        assert!(!trava(&key(&["delete"])));
        assert!(!trava(&key(&["alt", "f4"])));
        assert!(!trava(&key(&["ctrl", "w"])));
        assert!(!trava(&text("ipconfig /all\r\n")));
        assert!(!trava(&query_click("Salvar")));
        assert!(!trava(&query_click("Instalar")));
        assert!(!trava(&query_click("Fechar")));
        assert!(!trava(&query_click("Sair")));
        assert!(!trava(&query_click("Finalizar")));
        assert!(!trava(&query_click("Formatar")));
        assert!(!trava(&query_click("Restaurar")));
        assert!(!trava(&query_click("Senha")));
        assert!(!trava(&query_click("Reiniciar")));
        assert!(!trava(&text("msiexec /x {GUID} /qn")));
        assert!(!trava(&text("Uninstall-Package Foo")));

        // Travados.
        assert!(trava(&key(&["shift", "delete"])));
        assert!(trava(&text("del c:\\x.txt")));
        assert!(trava(&text("reg delete HKLM\\x")));
        assert!(trava(&text("shutdown /r")));
        assert!(trava(&text("Format-Volume -DriveLetter D")));
        assert!(trava(&text("net user joao /delete")));
        assert!(trava(&query_click("Excluir")));
        assert!(trava(&query_click("Não salvar")));
        assert!(trava(&query_click("Pagar com Pix")));
        assert!(trava(&query_click("Enviar")));
        assert!(trava(&query_click("Esvaziar Lixeira")));
        assert!(trava(&query_click("Formatar disco")));
        assert!(trava(&query_click("Alterar senha")));
        assert!(trava(&query_click("Finalizar compra")));
        assert!(trava(&query_click("Desligar")));
        assert!(trava(&query_click("Reiniciar agora")));
        assert!(trava(&text("shutdown /r /t 0")));
        assert!(trava(&text("Stop-Computer")));

        // Pares condicionais não destrutivos ficam livres.
        assert!(!trava(&text("reg query HKLM\\x")));
        assert!(!trava(&text("net use")));
    }

    #[test]
    fn original_continua_igual() {
        assert!(requires_review(&key(&["enter"])));
        assert!(!trava(&key(&["enter"])));
        assert!(destructive("submit"));
        assert!(!trava_rotulo("submit"));
    }


    #[test]
    fn barreira_terminal_694() {
        let txt = |t: &str| Update::Ready(Action::Text(t.to_string()));
        let key = |k: &[&str]| Update::Ready(Action::Key { chord: k.iter().map(|s| s.to_string()).collect() });
        // terminal: nada passa, salvo Win+D
        assert!(barreira_terminal("ConsoleWindowClass", "C:\\WINDOWS\\system32\\cmd.exe", &txt("dir")).is_some());
        assert!(barreira_terminal("CASCADIA_HOSTING_WINDOW_CLASS", "Windows PowerShell", &key(&["enter"])).is_some());
        assert!(barreira_terminal("Qualquer", "Administrador: Windows PowerShell", &txt("x")).is_some());
        assert!(barreira_terminal("ConsoleWindowClass", "cmd", &key(&["win", "d"])).is_none());
        // Executar: só programa permitido
        assert!(barreira_terminal("#32770", "Executar", &txt("notepad")).is_none());
        assert!(barreira_terminal("#32770", "Run", &txt("notepad C:\\Users\\u\\AppData\\Local\\Temp\\deskdive-teste.txt")).is_none());
        assert!(barreira_terminal("#32770", "Executar", &key(&["enter"])).is_none());
        assert!(barreira_terminal("#32770", "Executar", &txt("cmd")).is_some());
        assert!(barreira_terminal("#32770", "Executar", &txt("powershell -enc AAA")).is_some());
        assert!(barreira_terminal("#32770", "Executar", &txt("notepad & cmd")).is_some());
        assert!(barreira_terminal("#32770", "Executar", &txt("notepad C:\\x\\%temp%.txt")).is_some());
        assert!(barreira_terminal("#32770", "Executar", &key(&["ctrl", "v"])).is_some());
        // janela comum: a barreira não se mete
        assert!(barreira_terminal("RichEditD2DPT", "Sem título - Bloco de Notas", &txt("Teste - TI")).is_none());
        assert!(barreira_terminal("ConsoleWindowClass", "cmd", &Update::Ready(Action::Wait(Duration::from_millis(5)))).is_none());
    }

}
