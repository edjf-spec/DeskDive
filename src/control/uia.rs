#[cfg(windows)]
use windows::Win32::{
    Foundation::POINT,
    System::Com::{CoCreateInstance, CoInitializeEx, CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED},
    UI::Accessibility::{CUIAutomation, IUIAutomation},
};

pub fn nome_no_ponto(x: i32, y: i32) -> Option<String> {
    #[cfg(windows)]
    {
        unsafe {
let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            
            if let Ok(automation) = CoCreateInstance::<_, IUIAutomation>(
                &CUIAutomation,
                None,
                CLSCTX_INPROC_SERVER,
            ) {
                if let Ok(element) = automation.ElementFromPoint(POINT { x, y }) {
                    if let Ok(name) = element.CurrentName() {
                        return Some(name.to_string());
                    }
                }
            }
        }
    }
    
    #[cfg(not(windows))]
    {
        let _ = (x, y);
    }
    
    None
}

pub fn nome_focado() -> Option<String> {
    #[cfg(windows)]
    {
        unsafe {
let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            
            if let Ok(automation) = CoCreateInstance::<_, IUIAutomation>(
                &CUIAutomation,
                None,
                CLSCTX_INPROC_SERVER,
            ) {
                if let Ok(element) = automation.GetFocusedElement() {
                    if let Ok(name) = element.CurrentName() {
                        return Some(name.to_string());
                    }
                }
            }
        }
    }
    
    #[cfg(not(windows))]
    {
        // Not implemented on non-Windows
    }

    None
}

/// #683: o campo com foco é de senha? (para não gravar o texto na auditoria)
pub fn foco_e_senha() -> bool {
    #[cfg(windows)]
    {
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            if let Ok(automation) = CoCreateInstance::<_, IUIAutomation>(&CUIAutomation, None, CLSCTX_INPROC_SERVER) {
                if let Ok(element) = automation.GetFocusedElement() {
                    return element.CurrentIsPassword().map(|b| b.as_bool()).unwrap_or(false);
                }
            }
        }
    }
    false
}
/// #694: texto do campo com foco, para conferir a digitação (TextPattern, senão ValuePattern).
/// None = campo sem leitura (ou senha): a digitação não pode ser conferida.
pub fn valor_focado() -> Option<String> {
    #[cfg(windows)]
    {
        use windows::Win32::UI::Accessibility::{
            IUIAutomationTextPattern, IUIAutomationValuePattern, UIA_TextPatternId, UIA_ValuePatternId,
        };
        unsafe {
            let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
            let automation: IUIAutomation =
                CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER).ok()?;
            let element = automation.GetFocusedElement().ok()?;
            if element.CurrentIsPassword().map(|b| b.as_bool()).unwrap_or(true) {
                return None;
            }
            if let Ok(texto) = element.GetCurrentPatternAs::<IUIAutomationTextPattern>(UIA_TextPatternId)
                && let Ok(faixa) = texto.DocumentRange()
                && let Ok(s) = faixa.GetText(20000)
            {
                return Some(s.to_string());
            }
            if let Ok(valor) = element.GetCurrentPatternAs::<IUIAutomationValuePattern>(UIA_ValuePatternId)
                && let Ok(s) = valor.CurrentValue()
            {
                return Some(s.to_string());
            }
        }
    }
    None
}

/// #694: campo com foco + janela elevada, para a observação. Roda numa thread com prazo
/// curto (UIA pode travar em programa que não responde): passou do prazo = None.
pub fn foco_info() -> Option<crate::host::FocusInfo> {
    #[cfg(windows)]
    {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("deskdive-foco".into())
            .spawn(move || {
                let _ = tx.send(foco_info_agora());
            })
            .ok()?;
        rx.recv_timeout(std::time::Duration::from_millis(400)).ok()
    }
    #[cfg(not(windows))]
    {
        None
    }
}

/// Até 4000 caracteres do valor; campo de senha nunca tem valor lido.
#[cfg(windows)]
fn foco_info_agora() -> crate::host::FocusInfo {
    let mut info = crate::host::FocusInfo {
        elevated: janela_elevada(),
        ..Default::default()
    };
    // SAFETY: COM inicializado nesta thread; só leituras do elemento com foco.
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
        if let Ok(automation) =
            CoCreateInstance::<_, IUIAutomation>(&CUIAutomation, None, CLSCTX_INPROC_SERVER)
            && let Ok(element) = automation.GetFocusedElement()
        {
            info.name = element
                .CurrentName()
                .ok()
                .map(|s| s.to_string())
                .filter(|s| !s.is_empty());
            info.control = element.CurrentControlType().ok().map(|t| t.0);
            info.password = element
                .CurrentIsPassword()
                .map(|b| b.as_bool())
                .unwrap_or(true);
        }
    }
    if !info.password {
        info.value = valor_focado().map(|s| s.chars().take(4000).collect());
    }
    info
}

/// #694: a janela da frente roda com elevação acima da nossa? (o Windows bloqueia nosso
/// teclado/mouse nela). Processo que não deixa ler o token conta como elevado se nós não
/// somos. None = sem janela na frente ou sem leitura do nosso próprio token.
#[cfg(windows)]
fn janela_elevada() -> Option<bool> {
    use std::ffi::c_void;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId},
    };

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> HANDLE;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(process: HANDLE, access: u32, token: *mut HANDLE) -> i32;
        fn GetTokenInformation(
            token: HANDLE,
            class: i32,
            data: *mut c_void,
            size: u32,
            used: *mut u32,
        ) -> i32;
    }
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION: i32 = 20;
    // GetCurrentProcessToken() is an inline SDK pseudo-handle.
    const PROCESS_TOKEN: HANDLE = -4isize as HANDLE;

    fn elevado(token: HANDLE) -> Option<bool> {
        let mut valor: u32 = 0;
        let mut usado: u32 = 0;
        // SAFETY: TOKEN_ELEVATION é um u32; o buffer vive durante a chamada.
        let ok = unsafe {
            GetTokenInformation(
                token,
                TOKEN_ELEVATION,
                (&mut valor as *mut u32).cast(),
                size_of::<u32>() as u32,
                &mut usado,
            )
        };
        (ok != 0).then_some(valor != 0)
    }

    let nosso = elevado(PROCESS_TOKEN)?;
    // SAFETY: chamadas Win32 de leitura; os handles abertos são fechados abaixo.
    unsafe {
        let janela = GetForegroundWindow();
        if janela.is_null() {
            return None;
        }
        let mut pid: u32 = 0;
        GetWindowThreadProcessId(janela, &mut pid);
        if pid == 0 {
            return None;
        }
        if pid == std::process::id() {
            return Some(false);
        }
        let processo = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if processo.is_null() {
            return Some(!nosso);
        }
        let mut token: HANDLE = std::ptr::null_mut();
        let aberto = OpenProcessToken(processo, TOKEN_QUERY, &mut token) != 0;
        CloseHandle(processo);
        if !aberto {
            return Some(!nosso);
        }
        let dele = elevado(token);
        CloseHandle(token);
        Some(dele.unwrap_or(!nosso) && !nosso)
    }
}
