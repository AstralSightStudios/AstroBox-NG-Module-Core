use super::super::super::{Bond, Host, Mas, Wire, link::Link};
use super::*;
use std::{collections::VecDeque, sync::Arc};

const APP_ID: &str = "com.test.watch";
const FACE_ID: &str = "0123456789abcdef0123456789abcdef";
const CONTROL: u16 = 41;
const DATA: u16 = 42;
const SERVICE: u16 = 43;

struct Recorder;
impl Host for Recorder {
    fn mas(&self) -> Result<Box<dyn Mas>> {
        unreachable!()
    }
    fn progress(&self, done: usize, total: usize) {
        assert!(done <= total)
    }
}

#[derive(Default)]
struct Peer {
    queue: VecDeque<Vec<u8>>,
    file: Vec<u8>,
    received: Vec<u8>,
    tx: u64,
    face: bool,
    reject: bool,
}

impl Peer {
    fn queue_frame(&mut self, sid: u16, payload: &[u8]) {
        let mut frame = ((payload.len() + 3) as u16).to_be_bytes().to_vec();
        frame.extend((sid << 2).to_be_bytes());
        frame.push(0);
        frame.extend(payload);
        self.queue.push_back(frame);
    }
    fn event(&mut self, cmd: u8, anchor: &str, ack: bool, body: Option<Vec<u8>>) {
        let mut data = vec![cmd];
        data.extend(message(
            cmd.into(),
            anchor,
            ack,
            body.map(|v| (if self.face { 3 } else { 2 }, v)),
        ));
        self.queue_frame(SERVICE, &data);
    }
    fn service(&mut self, data: &[u8]) -> Result<()> {
        let request = Fields::parse(&data[1..])?;
        let header = request.nested(1)?;
        let anchor = header.text(1)?;
        match data[0] {
            10 => {
                assert_eq!(
                    request.nested(2)?.nested(16)?.int(1)?,
                    self.file.len() as u64
                );
                self.event(10, "stale", false, Some(bytes(17, number(1, 1))));
                self.event(10, anchor, false, Some(bytes(17, [])));
            }
            15 => {
                assert_eq!(request.nested(3)?.nested(7)?.text(3)?, FACE_ID);
                self.event(
                    16,
                    anchor,
                    false,
                    Some(bytes(8, [bytes(1, FACE_ID), number(2, 1)].concat())),
                );
            }
            16 | 17 => assert_eq!(header.int(3)?, 1),
            4 => {
                let action = request.nested(3)?.nested(2)?;
                assert_eq!(action.int(1)?, 1);
                assert_eq!(action.nested(2)?.text(1)?, FACE_ID);
                self.event(4, anchor, true, None);
            }
            _ => panic!("意外业务命令"),
        }
        Ok(())
    }
    fn control(&mut self, data: &[u8]) -> Result<()> {
        let fields: Value = serde_json::from_slice(data)?;
        if fields["msgId"] == "filetransfer-complete-rsp" {
            assert_eq!(fields["transId"], self.tx);
            assert_eq!(fields["result"], 0);
            return Ok(());
        }
        assert_eq!(fields["msgId"], "filetransfer-setup-req");
        assert_eq!(fields["peerId"], "60");
        assert_eq!(fields["channelId"], "101");
        assert_eq!(fields["fileSize"], self.file.len());
        assert_eq!(
            fields["fileInfo"],
            if self.face {
                "WF://wf/add"
            } else {
                "appstore_uri_package"
            }
        );
        self.tx = fields["transId"].as_u64().unwrap();
        self.queue_frame(CONTROL,&serde_json::to_vec(&json!({"transId":self.tx,"msgId":"filetransfer-setup-rsp","flowControlFlag":2,"result":0,"maxWindowSize":32}))?);
        Ok(())
    }
    fn data(&mut self, data: &[u8]) -> Result<()> {
        assert_eq!(data[0], 1);
        assert!((2..=32).contains(&data.len()));
        self.received.extend_from_slice(&data[1..]);
        if self.received.len() < self.file.len() {
            self.queue_frame(
                CONTROL,
                &serde_json::to_vec(
                    &json!({"transId":self.tx,"msgId":"filetransfer-window-size","windowSize":21}),
                )?,
            );
            return Ok(());
        }
        assert_eq!(self.received, self.file);
        if self.face {
            for status in [2, 3] {
                self.event(
                    17,
                    "install",
                    false,
                    Some(bytes(9, [bytes(1, FACE_ID), number(2, status)].concat())),
                );
            }
        } else {
            let status = if self.reject { 31 } else { 32 };
            self.event(
                5,
                "install",
                false,
                Some(bytes(
                    5,
                    [bytes(1, bytes(1, APP_ID)), number(2, status), number(3, 77)].concat(),
                )),
            );
        }
        self.queue_frame(
            CONTROL,
            &serde_json::to_vec(
                &json!({"transId":self.tx,"msgId":"filetransfer-complete-req","fileName":""}),
            )?,
        );
        Ok(())
    }
}
impl Wire for Peer {
    fn send(&mut self, frame: &[u8]) -> Result<()> {
        assert_eq!(frame[4], 0);
        match u16::from_be_bytes([frame[2], frame[3]]) >> 2 {
            SERVICE => self.service(&frame[5..]),
            CONTROL => self.control(&frame[5..]),
            DATA => self.data(&frame[5..]),
            _ => panic!("意外的业务通道"),
        }
    }
    fn receive(&mut self, _: Duration) -> Result<Option<Vec<u8>>> {
        Ok(self.queue.pop_front())
    }
    fn connected(&self) -> bool {
        true
    }
}

fn run(face: bool, reject: bool) -> Result<Value> {
    let mut file = if face {
        [
            b"oppoOPPO_WF\0\0\0\0\0\x78\x56\x34\x12".as_slice(),
            FACE_ID.as_bytes(),
            b"com.heytap.wearable.enginewf.Example",
        ]
        .concat()
    } else {
        b"\x30\x44\x02manifest.json\0pkg://com.test.watch\0".to_vec()
    };
    file.resize(180, 0);
    let peer = Peer {
        face,
        reject,
        file: file.clone(),
        ..Default::default()
    };
    let bond = Bond {
        local: [1; 6],
        remote: [2; 6],
        alias: [3; 6],
        key: Default::default(),
    };
    let mut session = Session::new(Box::new(peer), bond, Arc::new(Recorder));
    let container = if face { 112 } else { 272 };
    session.agents.insert(container, 60);
    session.channels.insert(3, vec![CONTROL, DATA]);
    session.channels.insert(container, vec![44]);
    session
        .channels
        .insert(if face { FACE } else { APP }, vec![SERVICE]);
    session.execute(
        if face { "installFace" } else { "installApp" },
        json!({}),
        Some(&file),
    )
}

#[test]
fn app_install_uses_matching_precheck_and_confirmation() {
    assert_eq!(run(false, false).unwrap()["id"], APP_ID);
    assert!(run(false, true).unwrap_err().to_string().contains("77"));
}

#[test]
fn face_install_acks_notifications_before_activation() {
    assert_eq!(run(true, false).unwrap()["id"], FACE_ID);
}

struct SettingsPeer {
    link: Link,
    settings: Vec<u8>,
    response: Option<Vec<u8>>,
    persist: bool,
}

impl Wire for SettingsPeer {
    fn send(&mut self, frame: &[u8]) -> Result<()> {
        assert_eq!(frame[4], 4);
        let request = self.link.unseal(&[0; 16], &frame[5..])?;
        let mut reply = vec![request[0]];
        match request[0] {
            47 | 74 => reply.extend(&self.settings),
            48 | 75 => {
                if self.persist {
                    self.settings = request[1..].to_vec()
                }
                reply.extend(number(1, 100000))
            }
            _ => panic!("意外控制中心命令"),
        }
        let encoded = self.link.seal(&[0; 16], &reply)?;
        let mut data = ((encoded.len() + 2) as u16).to_be_bytes().to_vec();
        data.extend(&frame[2..4]);
        data.extend(encoded);
        self.response = Some(data);
        Ok(())
    }
    fn receive(&mut self, _: Duration) -> Result<Option<Vec<u8>>> {
        Ok(self.response.take())
    }
    fn connected(&self) -> bool {
        true
    }
}

#[test]
fn encrypted_center_requires_confirmed_readback() {
    for quick in [false, true] {
        for persist in [false, true] {
            let row = |id| bytes(1, [number(1, id), number(3, 1)].concat());
            let peer = SettingsPeer {
                link: Link::new(Box::<Peer>::default()),
                settings: [row(11), row(22)].concat(),
                response: None,
                persist,
            };
            let bond = Bond {
                local: [1; 6],
                remote: [2; 6],
                alias: [3; 6],
                key: Default::default(),
            };
            let mut session = Session::new(Box::new(peer), bond, Arc::new(Recorder));
            session.channels.insert(1, vec![32]);
            let result = session.execute(
                "setCenter",
                json!({"quick":quick,"items":[{"id":22,"state":0},{"id":11,"state":1}]}),
                None,
            );
            if persist {
                let data = result.unwrap();
                assert_eq!(data["items"][0]["state"], 0);
                assert_eq!(data["items"][0]["id"], 22);
            } else {
                assert!(result.unwrap_err().to_string().contains("控制项与保存的设置不一致"));
            }
        }
    }
}
