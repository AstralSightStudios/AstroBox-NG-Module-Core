use super::*;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Setting {
    id: i32,
    state: i32,
}

struct Center<'a> {
    fields: Fields<'a>,
    order: Vec<Setting>,
    rows: HashMap<i32, Fields<'a>>,
    quick: bool,
}

impl<'a> Center<'a> {
    fn read(data: &'a [u8], quick: bool) -> Result<Self> {
        let fields = Fields::parse(data)?;
        let mut rows = HashMap::new();
        let mut order = Vec::new();
        for row in fields.repeated(1) {
            let row = row?;
            let id = row.int(1)? as i32;
            let state = row.int(3)? as i32;
            ensure!(rows.insert(id, row).is_none(), "控制项 {id} 重复");
            order.push(Setting { id, state });
        }
        Ok(Self {
            fields,
            rows,
            order,
            quick,
        })
    }

    fn fixed(&self, id: i32) -> bool {
        if self.quick {
            matches!(id, 0 | 25)
        } else {
            id == 5
        }
    }

    fn serialize(&self) -> Result<Value> {
        let mut items = Vec::new();
        for item in &self.order {
            let name = self.rows[&item.id].text(2)?;
            items.push(
                json!({"id":item.id,"state":item.state,"name":name,"fixed":self.fixed(item.id)}),
            );
        }
        Ok(json!({"items":items}))
    }

    fn encode(&self, wanted: &[Setting]) -> Result<Vec<u8>> {
        ensure!(
            !wanted.is_empty() && wanted.len() == self.order.len(),
            "控制项已变更，刷新列表后重试"
        );
        let mut seen = HashSet::new();
        let mut encoded = Vec::new();
        for (index, item) in wanted.iter().enumerate() {
            let row = self
                .rows
                .get(&item.id)
                .context("控制项已变更，刷新列表后重试")?;
            ensure!(
                seen.insert(item.id) && matches!(item.state, 0 | 1),
                "无效的控制项或状态"
            );
            if self.fixed(item.id) {
                ensure!(item.state == row.int(3)? as i32, "固定项状态不可修改");
                ensure!(
                    !self.quick || item.id != 0 || index == 0,
                    "快捷中心的首项不可移动"
                );
            }
            let updated = row.replace(3, &number(3, item.state as u64));
            encoded.extend(bytes(1, updated));
        }
        Ok(self.fields.replace(1, &encoded))
    }
}

impl Session {
    pub(super) fn center(&mut self, write: bool, args: &Value) -> Result<Value> {
        let quick = args["quick"].as_bool().context("缺少控制中心类型")?;
        let read = if quick { 74 } else { 47 };
        let raw = self.exchange(1, read, &[])?;
        let prior = Center::read(&raw, quick)?;
        if !write {
            return prior.serialize();
        }
        let wanted = Vec::<Setting>::deserialize(&args["items"])?;
        let update = prior.encode(&wanted)?;
        let raw = self.exchange(1, read + 1, &update)?;
        let code = Fields::parse(&raw)?.num(1)?.context("手表未确认设置")?;
        ensure!(code == 100000, "手表拒绝修改控制项 ({code})");
        let raw = self.exchange(1, read, &[])?;
        let confirmed = Center::read(&raw, quick)?;
        ensure!(wanted == confirmed.order, "手表上的控制项与保存的设置不一致");
        confirmed.serialize()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn item(id: i32, state: i32) -> Setting {
        Setting { id, state }
    }
    fn row(id: u64) -> Vec<u8> {
        bytes(
            1,
            [
                number(1, id),
                bytes(2, "手表"),
                number(3, 1),
                number(19, 73),
            ]
            .concat(),
        )
    }

    #[test]
    fn preserves_unknown_items_and_extension_fields() {
        let data = [row(5), row(77), number(17, 3)].concat();
        let old = Center::read(&data, false).unwrap();
        let wanted = [item(77, 0), item(5, 1)];
        let written = old.encode(&wanted).unwrap();
        let new = Center::read(&written, false).unwrap();
        assert_eq!(new.order, wanted);
        assert_eq!(new.fields.int(17).unwrap(), 3);
        assert_eq!(new.rows[&77].text(2).unwrap(), "手表");
        assert_eq!(new.rows[&77].int(19).unwrap(), 73);
        assert!(old.encode(&[item(5, 0), item(77, 1)]).is_err());
        assert!(old.encode(&[item(5, 1)]).is_err());
        assert!(old.encode(&[item(5, 1), item(5, 1)]).is_err());
    }
    #[test]
    fn protects_quick_center_first_entry_and_state() {
        let data = [row(0), row(25)].concat();
        let old = Center::read(&data, true).unwrap();
        assert!(old.encode(&[item(25, 1), item(0, 1)]).is_err());
        assert!(old.encode(&[item(0, 1), item(25, 0)]).is_err());
        assert!(old.encode(&[item(0, 1), item(25, 1)]).is_ok());
    }
}
