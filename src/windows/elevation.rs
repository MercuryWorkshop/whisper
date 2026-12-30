use std::{
	env, io,
	os::windows::{
		ffi::OsStrExt,
		io::{AsRawHandle, FromRawHandle, OwnedHandle},
	},
	ptr, slice,
};

use windows_sys::{
	core::w,
	Win32::{
		Foundation::{ERROR_CANCELLED, WAIT_OBJECT_0},
		Globalization::lstrlenW,
		Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
		System::{
			Com::{
				CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
			},
			Environment::GetCommandLineW,
			Threading::{
				GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, WaitForSingleObject,
				INFINITE,
			},
		},
		UI::{
			Shell::{
				ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
				SHELLEXECUTEINFOW,
			},
			WindowsAndMessaging::SW_SHOWNORMAL,
		},
	},
};

/// Return `None` if the process is already elevated, or the launcher's exit code
/// if Windows relaunched the executable. The CLI waits for its elevated child.
pub fn elevate_if_needed(wait_for_child: bool) -> io::Result<Option<i32>> {
	let mut token = ptr::null_mut();
	if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
		return Err(io::Error::last_os_error());
	}
	let token = unsafe { OwnedHandle::from_raw_handle(token) };
	let mut elevation = TOKEN_ELEVATION::default();
	let mut returned = 0;
	if unsafe {
		GetTokenInformation(
			token.as_raw_handle(),
			TokenElevation,
			ptr::from_mut(&mut elevation).cast(),
			size_of::<TOKEN_ELEVATION>() as u32,
			&mut returned,
		)
	} == 0
	{
		return Err(io::Error::last_os_error());
	}
	if elevation.TokenIsElevated != 0 {
		return Ok(None);
	}

	let executable: Vec<_> = env::current_exe()?
		.as_os_str()
		.encode_wide()
		.chain([0])
		.collect();
	let directory: Vec<_> = env::current_dir()?
		.as_os_str()
		.encode_wide()
		.chain([0])
		.collect();
	// The process command line remains valid for the lifetime of the process.
	// Forward its parameter tail unchanged, including quotes and Unicode.
	let command_line = unsafe { GetCommandLineW() };
	let length = unsafe { lstrlenW(command_line) } as usize;
	let command = unsafe { slice::from_raw_parts(command_line, length) };
	let parameters = unsafe { command_line.add(arguments_offset(command)) };
	let mut mask = SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC;
	if wait_for_child {
		mask |= SEE_MASK_NOCLOSEPROCESS;
	}
	let mut launch = SHELLEXECUTEINFOW {
		cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
		fMask: mask,
		lpVerb: w!("runas"),
		lpFile: executable.as_ptr(),
		lpParameters: parameters,
		lpDirectory: directory.as_ptr(),
		nShow: SW_SHOWNORMAL,
		..Default::default()
	};

	let com = unsafe {
		CoInitializeEx(
			ptr::null(),
			(COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE) as u32,
		)
	};
	if com < 0 {
		return Err(io::Error::other(format!(
			"Could not initialize the Windows shell (0x{com:08X})"
		)));
	}
	let launched = unsafe { ShellExecuteExW(&mut launch) };
	let launch_error = (launched == 0).then(io::Error::last_os_error);
	unsafe { CoUninitialize() };
	if let Some(err) = launch_error {
		if err.raw_os_error() == Some(ERROR_CANCELLED as i32) {
			return Err(io::Error::new(
				io::ErrorKind::Interrupted,
				"Administrator approval was canceled",
			));
		}
		return Err(err);
	}

	if !wait_for_child || launch.hProcess.is_null() {
		return Ok(Some(0));
	}
	let child = unsafe { OwnedHandle::from_raw_handle(launch.hProcess) };
	if unsafe { WaitForSingleObject(child.as_raw_handle(), INFINITE) } != WAIT_OBJECT_0 {
		return Err(io::Error::last_os_error());
	}
	let mut exit_code = 0;
	if unsafe { GetExitCodeProcess(child.as_raw_handle(), &mut exit_code) } == 0 {
		return Err(io::Error::last_os_error());
	}
	Ok(Some(exit_code as i32))
}

fn arguments_offset(command: &[u16]) -> usize {
	const QUOTE: u16 = b'"' as u16;
	const SPACE: u16 = b' ' as u16;
	const TAB: u16 = b'\t' as u16;
	let mut quoted = false;
	let executable_end = command
		.iter()
		.position(|&unit| match unit {
			QUOTE => {
				quoted = !quoted;
				false
			}
			SPACE | TAB => !quoted,
			_ => false,
		})
		.unwrap_or(command.len());
	executable_end
		+ command[executable_end..]
			.iter()
			.take_while(|&&unit| matches!(unit, SPACE | TAB))
			.count()
}

#[cfg(test)]
#[test]
fn forwards_original_windows_arguments() {
	for (command, expected) in [
		("whisper.exe", ""),
		("whisper.exe\t  --version", "--version"),
		(
			r#""C:\Program Files\Whisper\whisper.exe" --url "ws://example.org/wisp/?a=1&b=2" --tun "Tún test""#,
			r#"--url "ws://example.org/wisp/?a=1&b=2" --tun "Tún test""#,
		),
	] {
		let wide: Vec<_> = command.encode_utf16().collect();
		assert_eq!(
			String::from_utf16(&wide[arguments_offset(&wide)..]).unwrap(),
			expected
		);
	}
}
