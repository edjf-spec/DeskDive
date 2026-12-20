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