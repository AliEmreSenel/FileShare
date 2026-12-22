//! Android: the app's Kotlin (`BleBridge` in apps/desktop/android) drives
//! Bluetooth LE, asking this side for the record to serve and handing it
//! the ones it reads, and pumps links through local sockets. Files for
//! other devices go through the system's own Bluetooth sharing
//! ([`share`]): Android has no API for Object Push.

use crate::{
    ble::{Beacon, Health, Running, Shared},
    link::Opened,
};
use async_trait::async_trait;
use jni::{
    objects::{JByteArray, JClass, JObject, JString, JValue},
    sys::{jboolean, jbyteArray, jint, JNI_FALSE, JNI_TRUE},
    JNIEnv, JavaVM,
};
use std::{
    io,
    os::fd::{FromRawFd, OwnedFd},
    path::PathBuf,
    sync::{Arc, Mutex},
};

static SHARED: Mutex<Option<Arc<Shared>>> = Mutex::new(None);

fn shared() -> Option<Arc<Shared>> {
    SHARED.lock().unwrap().clone()
}

/// Call a static method of one of the app's Kotlin objects.
fn call<T>(
    class: &str,
    f: impl FnOnce(&mut JNIEnv, &JClass, &JObject) -> jni::errors::Result<T>,
) -> io::Result<T> {
    let ctx = ndk_context::android_context();
    if ctx.vm().is_null() || ctx.context().is_null() {
        return Err(io::Error::other("the app isn't running"));
    }
    // SAFETY: the pointers come from the Android runtime via ndk-context and
    // stay valid for the life of the process.
    let vm = unsafe { JavaVM::from_raw(ctx.vm().cast()) }.map_err(io::Error::other)?;
    let mut env = vm.attach_current_thread().map_err(io::Error::other)?;
    let context = unsafe { JObject::from_raw(ctx.context().cast()) };
    let result = (|| {
        // App classes aren't visible to FindClass on native threads.
        let loader = env
            .call_method(&context, "getClassLoader", "()Ljava/lang/ClassLoader;", &[])?
            .l()?;
        let name = env.new_string(class)?;
        let class: JClass = env
            .call_method(
                &loader,
                "loadClass",
                "(Ljava/lang/String;)Ljava/lang/Class;",
                &[JValue::Object(&name)],
            )?
            .l()?
            .into();
        f(&mut env, &class, &context)
    })();
    if result.is_err() && env.exception_check().unwrap_or(false) {
        let _ = env.exception_describe();
        let _ = env.exception_clear();
    }
    // The context is a global reference owned by the runtime.
    std::mem::forget(context);
    result.map_err(io::Error::other)
}

/// A Kotlin method that returns "" when it worked, otherwise why not.
fn outcome(env: &mut JNIEnv, value: JObject) -> jni::errors::Result<Result<(), String>> {
    let text: String = env.get_string(&JString::from(value))?.into();
    Ok(if text.is_empty() { Ok(()) } else { Err(text) })
}

pub struct AndroidBeacon;

struct Started;

#[async_trait]
impl Running for Started {
    fn health(&self) -> Health {
        let running = call("io.fileshare.desktop.BleBridge", |env, class, _| {
            env.call_static_method(class, "running", "()Z", &[])?.z()
        });
        match running {
            Ok(false) => Health::Stopped,
            _ => Health::Working,
        }
    }

    async fn open(&self, address: &str, psm: u16) -> io::Result<Opened> {
        let address = address.to_string();
        let fd = tokio::task::spawn_blocking(move || {
            call("io.fileshare.desktop.BleBridge", |env, class, _| {
                let address = env.new_string(address)?;
                env.call_static_method(
                    class,
                    "open",
                    "(Ljava/lang/String;I)I",
                    &[JValue::Object(&address), JValue::Int(psm.into())],
                )?
                .i()
            })
        })
        .await
        .map_err(io::Error::other)??;
        opened(fd).ok_or_else(|| io::Error::other("the device didn't open a link"))?()
    }
}

/// Finishes a link from the descriptor BleBridge gave away.
fn opened(fd: i32) -> Option<impl FnOnce() -> io::Result<Opened> + Send> {
    if fd < 0 {
        return None;
    }
    // SAFETY: BleBridge detached it: nobody else has it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    Some(move || Opened::piped(fd, None))
}

impl Drop for Started {
    fn drop(&mut self) {
        let _ = call("io.fileshare.desktop.BleBridge", |env, class, _| {
            env.call_static_method(class, "stop", "()V", &[])?;
            Ok(())
        });
        *SHARED.lock().unwrap() = None;
    }
}

#[async_trait]
impl Beacon for AndroidBeacon {
    async fn start(&self, shared: Arc<Shared>) -> io::Result<Box<dyn Running>> {
        *SHARED.lock().unwrap() = Some(shared);
        let started = tokio::task::spawn_blocking(|| {
            call("io.fileshare.desktop.BleBridge", |env, class, context| {
                let r = env
                    .call_static_method(
                        class,
                        "start",
                        "(Landroid/content/Context;)Ljava/lang/String;",
                        &[JValue::Object(context)],
                    )?
                    .l()?;
                outcome(env, r)
            })
        })
        .await
        .map_err(io::Error::other)??;
        match started {
            Ok(()) => Ok(Box::new(Started)),
            Err(why) => {
                *SHARED.lock().unwrap() = None;
                Err(io::Error::other(why))
            }
        }
    }
}

/// Hand files to the system's Bluetooth sharing, which asks for a device.
pub fn share(paths: &[PathBuf]) -> io::Result<()> {
    call(
        "io.fileshare.desktop.BluetoothShare",
        |env, class, context| {
            let list =
                env.new_object_array(paths.len() as i32, "java/lang/String", JObject::null())?;
            for (i, p) in paths.iter().enumerate() {
                let s = env.new_string(p.to_string_lossy())?;
                env.set_object_array_element(&list, i as i32, s)?;
            }
            let r = env
                .call_static_method(
                    class,
                    "send",
                    "(Landroid/content/Context;[Ljava/lang/String;)Ljava/lang/String;",
                    &[JValue::Object(context), JValue::Object(&list)],
                )?
                .l()?;
            outcome(env, r)
        },
    )?
    .map_err(io::Error::other)
}

// ---- Called from BleBridge ------------------------------------------------

/// `BleBridge.served()`: the record to serve, empty when there is none.
#[no_mangle]
pub extern "system" fn Java_io_fileshare_desktop_BleBridge_served(
    env: JNIEnv,
    _class: JClass,
) -> jbyteArray {
    let value = shared().and_then(|s| s.served()).unwrap_or_default();
    env.byte_array_from_slice(&value)
        .map(|a| a.into_raw())
        .unwrap_or(std::ptr::null_mut())
}

/// `BleBridge.shouldRead(address)`: whether that device is due a read.
#[no_mangle]
pub extern "system" fn Java_io_fileshare_desktop_BleBridge_shouldRead(
    mut env: JNIEnv,
    _class: JClass,
    address: JString,
) -> jboolean {
    let Ok(address) = env.get_string(&address).map(String::from) else {
        return JNI_FALSE;
    };
    if shared().is_some_and(|s| s.should_read(&address)) {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}

/// `BleBridge.found(address, value)`: a record read from another device.
#[no_mangle]
pub extern "system" fn Java_io_fileshare_desktop_BleBridge_found(
    mut env: JNIEnv,
    _class: JClass,
    address: JString,
    value: JByteArray,
) {
    let Ok(address) = env.get_string(&address).map(String::from) else {
        return;
    };
    if let (Some(s), Ok(bytes)) = (shared(), env.convert_byte_array(&value)) {
        s.found(&address, &bytes);
    }
}

/// `BleBridge.listening(psm)`: where it takes links.
#[no_mangle]
pub extern "system" fn Java_io_fileshare_desktop_BleBridge_listening(
    _env: JNIEnv,
    _class: JClass,
    psm: jint,
) {
    if let Some(s) = shared() {
        s.links.set_psm(u16::try_from(psm).ok());
    }
}

/// `BleBridge.opened(address, fd)`: another device opened a link.
#[no_mangle]
pub extern "system" fn Java_io_fileshare_desktop_BleBridge_opened(
    mut env: JNIEnv,
    _class: JClass,
    address: JString,
    fd: jint,
) {
    let link = opened(fd);
    let address = env.get_string(&address).map(String::from);
    if let (Some(s), Some(link), Ok(address)) = (shared(), link, address) {
        s.links.accepted(address, link);
    }
}
