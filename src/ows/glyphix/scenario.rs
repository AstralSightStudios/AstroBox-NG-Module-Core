use super::*;
use crate::ows::{Bond, Host, Wire};
use std::sync::{Arc, Mutex};

#[derive(Default)]
struct State {
    data: Vec<u8>,
    installed: bool,
    cleaned: bool,
    reject: bool,
    version: String,
}
struct HostStub(Arc<Mutex<State>>);
struct Codec(Arc<Mutex<State>>);
impl Host for HostStub {
    fn mas(&self) -> Result<Box<dyn Mas>> {
        Ok(Box::new(Codec(self.0.clone())))
    }
    fn progress(&self, done: usize, total: usize) {
        assert!(done <= total);
        assert_eq!(self.0.lock().unwrap().data.len(), done);
    }
}

impl Mas for Codec {
    fn hash(&self) -> &str {
        "mock"
    }
    fn seed(&self) -> Result<String> {
        unreachable!()
    }
    fn icon(&self, _: &[u8]) -> Result<Vec<u8>> {
        unreachable!()
    }
    fn run(&mut self, args: Value, body: &[u8]) -> Result<(Value, Vec<u8>)> {
        let mut st = self.0.lock().unwrap();
        let value = match args["op"].as_str().unwrap() {
            "receive" => return Ok((serde_json::from_slice(body)?, vec![])),
            "_link_up2" => json!({"mass":"/user/mass","block":31}),
            "inventory" if st.installed => {
                json!([{"id":"com.example.ows","name":"Demo","version":st.version}])
            }
            "inventory" => json!([]),
            "prefix_open" => {
                assert_eq!(args["directory"], "/user/mass");
                assert!(args["cache"].as_str().unwrap().ends_with(".pkg.cache"));
                json!(7)
            }
            "write_by_offset" => {
                assert_eq!(args["fd"], 7);
                assert_eq!(args["offset"], st.data.len());
                assert!(body.len() <= 31);
                let count = body.len().min(9);
                st.data.extend(&body[..count]);
                json!(count)
            }
            "suffix_close" => json!(0),
            "user_app_install" => {
                if st.reject {
                    json!(4)
                } else {
                    st.installed = true;
                    json!(0)
                }
            }
            "remove" => {
                st.cleaned = true;
                json!(0)
            }
            _ => panic!("意外操作"),
        };
        let reply = json!({"token":args["token"],"result":value});
        Ok((json!({"wait":true}), serde_json::to_vec(&reply)?))
    }
}

#[derive(Default)]
struct Echo(Option<Vec<u8>>);
impl Wire for Echo {
    fn connected(&self) -> bool {
        true
    }
    fn send(&mut self, frame: &[u8]) -> Result<()> {
        assert_eq!(frame[2..6], [0, 132, 0, 1]);
        self.0 = Some(frame.to_vec());
        Ok(())
    }
    fn receive(&mut self, _: Duration) -> Result<Option<Vec<u8>>> {
        Ok(self.0.take())
    }
}
#[test]
fn cr_install_requires_matching_version_and_cleans_staging() {
    let mut package = vec![0; 48];
    package[..5].copy_from_slice(b"CR\0\0\x01");
    package[32..36].copy_from_slice(&0x704e7b48u32.to_le_bytes());
    package[36] = 48;
    package.extend([0xae, 0xb5, 0x68, 1]);
    package.resize(64, 0);
    for value in ["com.example.ows", "Demo", "1.0"] {
        package.extend((value.len() as u16).to_le_bytes());
        package.extend(value.as_bytes());
    }
    package[40] = (package.len() - 48) as u8;
    for (version, reject, success) in [
        ("1.0", false, true),
        ("1.0", true, false),
        ("2.0", false, false),
    ] {
        let state = Arc::new(Mutex::new(State {
            version: version.into(),
            reject,
            ..Default::default()
        }));
        let bond = Bond {
            local: [0; 6],
            alias: [1; 6],
            remote: [2; 6],
            key: Default::default(),
        };
        let mut session = Session::new(
            Box::new(Echo::default()),
            bond,
            Arc::new(HostStub(state.clone())),
        );
        session.channels.insert(102, vec![33]);
        let result = session.execute("installApp", json!({}), Some(&package));
        assert_eq!(result.is_ok(), success);
        if success {
            assert_eq!(result.unwrap()["glyphix"], true);
        }
        let observed = state.lock().unwrap();
        assert!(observed.cleaned);
        assert_eq!(observed.data, package);
    }
}
