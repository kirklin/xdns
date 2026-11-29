//! Messages: the header, the question and the three sections of records (RFC 1035, section 4).

use std::fmt;

use crate::edns::option;
use crate::read::Reader;
use crate::write::Writer;
use crate::{Class, Data, Edns, EdnsOption, Error, HEADER_LEN, MAX_MESSAGE, Name, Opcode, Rcode, Record, Result, Type};

/// What a message asks: a name, a type and a class.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Question {
    /// The name that is asked about.
    pub name: Name,
    /// The type of record that is asked for.
    pub kind: Type,
    /// The class that is asked in.
    pub class: Class,
}

impl Question {
    /// A question in the Internet class.
    pub fn new(name: Name, kind: Type) -> Question {
        Question { name, kind, class: Class::IN }
    }
}

/// The question as tools print it: name, class, type.
impl fmt::Display for Question {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {} {}", self.name, self.class, self.kind)
    }
}

/// A query or a response.
///
/// ```
/// use xdns_wire::{Data, Message, Question, Record, Type};
/// let mut query = Message::query(Question::new("example.com".parse().unwrap(), Type::A));
/// query.id = 0x1234;
/// let mut response = Message::response_to(&query);
/// response.answers.push(Record::new("example.com".parse().unwrap(), 300, Data::A("192.0.2.1".parse().unwrap())));
/// let bytes = response.encode().unwrap();
/// assert_eq!(Message::parse(&bytes).unwrap(), response);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Message {
    /// What ties a response to its query.
    pub id: u16,
    /// Whether this is a response.
    pub response: bool,
    /// What the message asks the server to do.
    pub opcode: Opcode,
    /// The server answers from a zone it keeps.
    pub authoritative: bool,
    /// The message did not fit and records were left out.
    pub truncated: bool,
    /// The client asks the server to look the answer up where it does not have it.
    pub recursion_desired: bool,
    /// The server looks answers up where it does not have them.
    pub recursion_available: bool,
    /// The server has checked the signatures of the answer, or in a query, the client wants
    /// to be told whether it has.
    pub authentic_data: bool,
    /// The client wants the answer whether its signatures hold or not.
    pub checking_disabled: bool,
    /// How the server answered: the four bits of the header and, above them, the eight bits
    /// of the OPT record.
    pub rcode: Rcode,
    /// What is asked: one question, in every message that is in use.
    pub questions: Vec<Question>,
    /// The records that answer the question.
    pub answers: Vec<Record>,
    /// The records that say who is authoritative.
    pub authorities: Vec<Record>,
    /// Records that go with the others, the OPT record not among them.
    pub additionals: Vec<Record>,
    /// What the OPT record says, where the message has one.
    pub edns: Option<Edns>,
}

impl Message {
    /// A query with one question that asks the server to look the answer up, without an OPT
    /// record, and with the identifier zero.
    pub fn query(question: Question) -> Message {
        Message {
            id: 0,
            response: false,
            opcode: Opcode::QUERY,
            authoritative: false,
            truncated: false,
            recursion_desired: true,
            recursion_available: false,
            authentic_data: false,
            checking_disabled: false,
            rcode: Rcode::NOERROR,
            questions: vec![question],
            answers: Vec::new(),
            authorities: Vec::new(),
            additionals: Vec::new(),
            edns: None,
        }
    }

    /// An empty response to a query: its identifier, operation, questions and its wishes
    /// about recursion and checking, with no error.
    pub fn response_to(query: &Message) -> Message {
        Message {
            id: query.id,
            response: true,
            opcode: query.opcode,
            recursion_desired: query.recursion_desired,
            checking_disabled: query.checking_disabled,
            questions: query.questions.clone(),
            ..Message::query(Question::new(Name::root(), Type::A))
        }
    }

    /// The one question of the message, where it has exactly one.
    pub fn question(&self) -> Option<&Question> {
        match self.questions.as_slice() {
            [question] => Some(question),
            _ => None,
        }
    }

    /// Reads a message. Every count and length has to be met by the bytes, to the last byte.
    pub fn parse(bytes: &[u8]) -> Result<Message> {
        let mut reader = Reader::new(bytes);
        let id = reader.u16()?;
        let flags = reader.u16()?;
        let counts = [reader.u16()?, reader.u16()?, reader.u16()?, reader.u16()?];
        let mut questions = Vec::new();
        for _ in 0..counts[0] {
            questions.push(Question { name: reader.name()?, kind: Type(reader.u16()?), class: Class(reader.u16()?) });
        }
        let mut edns = None;
        let mut sections = [Vec::new(), Vec::new(), Vec::new()];
        for (section, count) in counts[1..].iter().enumerate() {
            for _ in 0..*count {
                let name = reader.name()?;
                let kind = Type(reader.u16()?);
                if kind == Type::OPT {
                    // One OPT record, under the root, among the additional records (RFC 6891,
                    // section 6.1.1).
                    if section != 2 || !name.is_root() || edns.is_some() {
                        return Err(Error::Edns);
                    }
                    edns = Some(Edns::read(&mut reader)?);
                    continue;
                }
                let class = Class(reader.u16()?);
                // Seconds are 31 bits: a value with the top bit set stands for zero (RFC 2181,
                // section 8).
                let ttl = Some(reader.u32()?).filter(|ttl| *ttl <= i32::MAX as u32).unwrap_or(0);
                let length = usize::from(reader.u16()?);
                let data = Data::read(kind, class, reader.part(length)?)?;
                sections[section].push(Record { name, class, ttl, data });
            }
        }
        if !reader.is_empty() {
            return Err(Error::Trailing);
        }
        let [answers, authorities, additionals] = sections;
        let (edns, upper) = match edns {
            Some((edns, upper)) => (Some(edns), u16::from(upper)),
            None => (None, 0),
        };
        Ok(Message {
            id,
            response: flags & 0x8000 != 0,
            opcode: Opcode((flags >> 11 & 0xf) as u8),
            authoritative: flags & 0x0400 != 0,
            truncated: flags & 0x0200 != 0,
            recursion_desired: flags & 0x0100 != 0,
            recursion_available: flags & 0x0080 != 0,
            authentic_data: flags & 0x0020 != 0,
            checking_disabled: flags & 0x0010 != 0,
            rcode: Rcode(upper << 4 | flags & 0xf),
            questions,
            answers,
            authorities,
            additionals,
            edns,
        })
    }

    /// Writes the message in full.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let (bytes, complete) = self.write(MAX_MESSAGE)?;
        if complete { Ok(bytes) } else { Err(Error::TooLong) }
    }

    /// Writes as much of the message as `limit` bytes hold, the way a server answers over UDP
    /// (RFC 2181, section 9).
    ///
    /// The header, the questions and the OPT record are always written. Records are left out
    /// in whole sets, from the end. When a set of the answer or of the authority section is
    /// left out, the message says that it is truncated, and nothing behind that set is
    /// written; additional records are left out without saying so.
    pub fn encode_within(&self, limit: usize) -> Result<Vec<u8>> {
        self.write(limit.min(MAX_MESSAGE)).map(|(bytes, _)| bytes)
    }

    /// Writes the message in full with padding behind the options of its OPT record, so that
    /// its length is a multiple of `block` bytes: 128 for a query and 468 for a response, on
    /// a transport that is encrypted (RFC 8467). A message without an OPT record is written as
    /// it is.
    pub fn encode_padded(&self, block: usize) -> Result<Vec<u8>> {
        let Some(edns) = &self.edns else { return self.encode() };
        if block == 0 || edns.option(option::PADDING).is_some() {
            return self.encode();
        }
        // The option itself takes four bytes.
        let unpadded = self.encode()?.len() + 4;
        let padding = (block - unpadded % block) % block;
        let mut padded = self.clone();
        let options = &mut padded.edns.as_mut().expect("a message with an OPT record").options;
        options.push(EdnsOption::Padding(u16::try_from(padding).map_err(|_| Error::TooLong)?));
        padded.encode()
    }

    /// Writes what fits into `limit` bytes, and says whether that is all of the message.
    fn write(&self, limit: usize) -> Result<(Vec<u8>, bool)> {
        let upper = u8::try_from(self.rcode.0 >> 4).map_err(|_| Error::Rcode)?;
        if upper != 0 && self.edns.is_none() {
            return Err(Error::Rcode);
        }
        if self.opcode.0 > 0xf {
            return Err(Error::Opcode);
        }
        let mut writer = Writer::new();
        writer.bytes(&[0; HEADER_LEN]);
        for question in &self.questions {
            writer.name(&question.name);
            writer.u16(question.kind.0);
            writer.u16(question.class.0);
        }
        // The OPT record goes last, and its place is kept free from the start.
        let reserved = match &self.edns {
            Some(edns) => edns.wire_len()?,
            None => 0,
        };
        let room = limit.checked_sub(reserved).filter(|room| writer.len() <= *room).ok_or(Error::TooLong)?;

        let mut counts = [0usize; 3];
        let (mut truncated, mut complete) = (false, true);
        for (section, records) in [&self.answers, &self.authorities, &self.additionals].into_iter().enumerate() {
            let mut rest = records.as_slice();
            while let Some(first) = rest.first() {
                if matches!(first.data, Data::Unknown { kind: Type::OPT, .. }) {
                    return Err(Error::Edns);
                }
                let (set, behind) = rest.split_at(rest.iter().take_while(|record| record.same_set(first)).count());
                let before = writer.len();
                for record in set {
                    record.write(&mut writer)?;
                }
                if writer.len() > room {
                    writer.cut(before);
                    complete = false;
                    truncated = section < 2;
                    break;
                }
                counts[section] += set.len();
                rest = behind;
            }
            if !complete {
                break;
            }
        }
        if let Some(edns) = &self.edns {
            edns.write(&mut writer, upper)?;
            counts[2] += 1;
        }

        let flags = u16::from(self.response) << 15
            | u16::from(self.opcode.0) << 11
            | u16::from(self.authoritative) << 10
            | u16::from(self.truncated || truncated) << 9
            | u16::from(self.recursion_desired) << 8
            | u16::from(self.recursion_available) << 7
            | u16::from(self.authentic_data) << 5
            | u16::from(self.checking_disabled) << 4
            | self.rcode.0 & 0xf;
        writer.set_u16(0, self.id);
        writer.set_u16(2, flags);
        for (at, count) in [self.questions.len(), counts[0], counts[1], counts[2]].into_iter().enumerate() {
            writer.set_u16(4 + 2 * at, u16::try_from(count).map_err(|_| Error::TooLong)?);
        }
        if writer.len() > MAX_MESSAGE {
            return Err(Error::TooLong);
        }
        Ok((writer.finish(), complete))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::{Mx, Param, Soa, Srv, Svcb, Txt, ede};

    fn name(text: &str) -> Name {
        text.parse().unwrap()
    }

    fn a(owner: &str, address: &str) -> Record {
        Record::new(name(owner), 300, Data::A(address.parse().unwrap()))
    }

    /// A query for the addresses of `example.com` as `dig` sends it.
    const QUERY: &[u8] = b"\x9a\x4b\x01\x20\x00\x01\x00\x00\x00\x00\x00\x01\x07example\x03com\x00\x00\x01\x00\x01\x00\x00\x29\x04\xd0\x00\x00\x00\x00\x00\x0c\x00\x0a\x00\x08\x11\x22\x33\x44\x55\x66\x77\x88";

    #[test]
    fn a_query_is_read_and_written_as_it_was() {
        let query = Message::parse(QUERY).unwrap();
        let mut expected = Message::query(Question::new(name("example.com"), Type::A));
        expected.id = 0x9a4b;
        expected.authentic_data = true;
        expected.edns = Some(Edns { options: vec![EdnsOption::Cookie { client: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88], server: Vec::new() }], ..Edns::default() });
        assert_eq!(query, expected);
        assert_eq!(query.encode().unwrap(), QUERY);
        assert_eq!(query.question().unwrap().to_string(), "example.com. IN A");
    }

    #[test]
    fn a_response_is_read_with_its_names_in_full() {
        // The answer of a resolver to the query for the mail hosts of example.com: two records
        // whose names point at the question, and the address of one host.
        let bytes = [
            &b"\x12\x34\x81\x80\x00\x01\x00\x02\x00\x00\x00\x01"[..],
            b"\x07example\x03com\x00\x00\x0f\x00\x01",
            b"\xc0\x0c\x00\x0f\x00\x01\x00\x00\x0e\x10\x00\x09\x00\x0a\x04mail\xc0\x0c",
            b"\xc0\x0c\x00\x0f\x00\x01\x00\x00\x0e\x10\x00\x08\x00\x14\x03mx2\xc0\x0c",
            b"\xc0\x2b\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\xc0\x00\x02\x19",
        ]
        .concat();
        let response = Message::parse(&bytes).unwrap();
        assert!(response.response && response.recursion_desired && response.recursion_available && !response.authoritative && !response.truncated);
        assert_eq!((response.id, response.opcode, response.rcode), (0x1234, Opcode::QUERY, Rcode::NOERROR));
        assert_eq!(response.questions, [Question::new(name("example.com"), Type::MX)]);
        assert_eq!(
            response.answers,
            [
                Record::new(name("example.com"), 3600, Data::Mx(Mx { preference: 10, exchange: name("mail.example.com") })),
                Record::new(name("example.com"), 3600, Data::Mx(Mx { preference: 20, exchange: name("mx2.example.com") })),
            ]
        );
        assert_eq!(response.additionals, [Record::new(name("mail.example.com"), 60, Data::A("192.0.2.25".parse().unwrap()))]);
        assert_eq!((response.authorities.len(), &response.edns), (0, &None));
        // Written again, the names point where they pointed.
        assert_eq!(response.encode().unwrap(), bytes);
    }

    #[test]
    fn the_response_code_has_its_upper_bits_in_the_opt_record() {
        let mut response = Message::response_to(&Message::query(Question::new(name("example.com"), Type::A)));
        response.rcode = Rcode::BADCOOKIE;
        assert_eq!(response.encode(), Err(Error::Rcode));
        response.edns = Some(Edns::default());
        let bytes = response.encode().unwrap();
        assert_eq!((bytes[3] & 0xf, bytes[bytes.len() - 6]), (7, 1));
        assert_eq!(Message::parse(&bytes).unwrap().rcode, Rcode::BADCOOKIE);
        response.rcode = Rcode(0x1000);
        assert_eq!(response.encode(), Err(Error::Rcode));
    }

    #[test]
    fn an_operation_is_one_the_header_has_room_for() {
        let mut message = Message::query(Question::new(Name::root(), Type::NS));
        message.opcode = Opcode(15);
        assert_eq!(Message::parse(&message.encode().unwrap()).unwrap().opcode, Opcode(15));
        message.opcode = Opcode(16);
        assert_eq!((message.encode(), message.encode_within(512), message.encode_padded(128)), (Err(Error::Opcode), Err(Error::Opcode), Err(Error::Opcode)));
    }

    #[test]
    fn every_flag_has_its_bit() {
        let mut message = Message::query(Question::new(Name::root(), Type::NS));
        message.recursion_desired = false;
        let flags = |message: &Message| u16::from_be_bytes([message.encode().unwrap()[2], message.encode().unwrap()[3]]);
        assert_eq!(flags(&message), 0);
        type Change = fn(&mut Message);
        let set: [(Change, u16); 9] = [
            (|message| message.response = true, 0x8000),
            (|message| message.opcode = Opcode::UPDATE, 0x2800),
            (|message| message.authoritative = true, 0x0400),
            (|message| message.truncated = true, 0x0200),
            (|message| message.recursion_desired = true, 0x0100),
            (|message| message.recursion_available = true, 0x0080),
            (|message| message.authentic_data = true, 0x0020),
            (|message| message.checking_disabled = true, 0x0010),
            (|message| message.rcode = Rcode::REFUSED, 0x0005),
        ];
        for (change, bits) in set {
            let mut changed = message.clone();
            change(&mut changed);
            assert_eq!(flags(&changed), bits);
            assert_eq!(Message::parse(&changed.encode().unwrap()).unwrap(), changed);
        }
        // The bit between the flags that has no meaning is read past.
        let mut bytes = message.encode().unwrap();
        bytes[3] |= 0x40;
        assert_eq!(Message::parse(&bytes).unwrap(), message);
    }

    #[test]
    fn seconds_with_the_top_bit_set_stand_for_zero() {
        let mut bytes = Message { answers: vec![a("a", "192.0.2.1")], ..Message::query(Question::new(name("a"), Type::A)) }.encode().unwrap();
        let ttl = bytes.len() - 10;
        bytes[ttl..ttl + 4].copy_from_slice(&0x8000_0000u32.to_be_bytes());
        assert_eq!(Message::parse(&bytes).unwrap().answers[0].ttl, 0);
        bytes[ttl..ttl + 4].copy_from_slice(&0x7fff_ffffu32.to_be_bytes());
        assert_eq!(Message::parse(&bytes).unwrap().answers[0].ttl, 0x7fff_ffff);
    }

    #[test]
    fn bytes_that_are_no_message_are_refused() {
        assert_eq!(Message::parse(b""), Err(Error::Short));
        assert_eq!(Message::parse(&QUERY[..11]), Err(Error::Short));
        assert_eq!(Message::parse(&QUERY[..20]), Err(Error::Short));
        assert_eq!(Message::parse(&QUERY[..QUERY.len() - 1]), Err(Error::Short));
        assert_eq!(Message::parse(&[QUERY, b"\x00"].concat()), Err(Error::Trailing));
        // More records announced than there are.
        let mut counted = QUERY.to_vec();
        counted[11] = 2;
        assert_eq!(Message::parse(&counted), Err(Error::Short));
        // The OPT record among the answers, under a name, and twice.
        let opt = &QUERY[29..];
        let with = |answers: u8, additionals: u8, records: &[&[u8]]| [&[0, 0, 0, 0, 0, 0, 0, answers, 0, 0, 0, additionals][..], &records.concat()].concat();
        assert_eq!(Message::parse(&with(1, 0, &[opt])), Err(Error::Edns));
        assert_eq!(Message::parse(&with(0, 1, &[b"\x01a\x00", &opt[1..]])), Err(Error::Edns));
        assert_eq!(Message::parse(&with(0, 2, &[opt, opt])), Err(Error::Edns));
        assert!(Message::parse(&with(0, 1, &[opt])).is_ok());
        // Data that is shorter than its record says.
        let mut record = Message { answers: vec![a("a", "192.0.2.1")], ..Message::query(Question::new(name("a"), Type::A)) }.encode().unwrap();
        let length = record.len() - 5;
        record[length] = 5;
        record.push(0);
        assert_eq!(Message::parse(&record), Err(Error::Data));
    }

    #[test]
    fn a_message_that_does_not_fit_leaves_out_whole_sets_from_the_end() {
        let mut response = Message::response_to(&Message::query(Question::new(name("example.com"), Type::A)));
        response.answers = (0..20).map(|index| a("example.com", &format!("192.0.2.{index}"))).collect();
        response.authorities = vec![Record::new(name("example.com"), 300, Data::Ns(name("ns1.example.com"))), Record::new(name("example.com"), 300, Data::Ns(name("ns2.example.com")))];
        response.additionals = vec![a("ns1.example.com", "192.0.2.53"), a("ns2.example.com", "192.0.2.54")];
        response.edns = Some(Edns::default());
        let full = response.encode().unwrap();
        // Header 12, question 17, twenty addresses of 16, two name servers of 18, two
        // addresses of 16, the OPT record of 11.
        assert_eq!(full.len(), 12 + 17 + 20 * 16 + 2 * 18 + 2 * 16 + 11);
        let sections = |bytes: &[u8]| {
            let message = Message::parse(bytes).unwrap();
            (message.truncated, message.answers.len(), message.authorities.len(), message.additionals.len(), message.edns.is_some())
        };
        assert_eq!(sections(&response.encode_within(full.len()).unwrap()), (false, 20, 2, 2, true));
        // One byte less: the last additional record goes, and nobody is told.
        let less = response.encode_within(full.len() - 1).unwrap();
        assert_eq!((less.len(), sections(&less)), (full.len() - 16, (false, 20, 2, 1, true)));
        assert_eq!(sections(&response.encode_within(full.len() - 32).unwrap()), (false, 20, 2, 0, true));
        // The two name servers are one set: they go together, and the message says so.
        let cut = response.encode_within(full.len() - 33).unwrap();
        assert_eq!((cut.len(), sections(&cut)), (full.len() - 32 - 36, (true, 20, 0, 0, true)));
        // The twenty addresses are one set too.
        let bare = response.encode_within(300).unwrap();
        assert_eq!((bare.len(), sections(&bare)), (12 + 17 + 11, (true, 0, 0, 0, true)));
        assert_eq!(response.encode_within(12 + 17 + 11).unwrap(), bare);
        assert_eq!(response.encode_within(12 + 17 + 10), Err(Error::TooLong));
        // A message that was truncated already stays so.
        response.truncated = true;
        assert!(sections(&response.encode_within(4096).unwrap()).0);
    }

    #[test]
    fn sets_that_are_apart_are_kept_apart() {
        let mut response = Message::response_to(&Message::query(Question::new(name("a"), Type::A)));
        response.answers = vec![a("a", "192.0.2.1"), Record::new(name("a"), 300, Data::Cname(name("b"))), a("a", "192.0.2.2"), a("a", "192.0.2.3")];
        // Header 12, question 7, an address of 16, a name of 15, two addresses of 16 each.
        let full = response.encode().unwrap();
        assert_eq!(full.len(), 12 + 7 + 16 + 15 + 32);
        let answers = |limit: usize| Message::parse(&response.encode_within(limit).unwrap()).unwrap().answers.len();
        assert_eq!((answers(full.len() - 1), answers(12 + 7 + 16 + 14), answers(12 + 7 + 15)), (2, 1, 0));
    }

    #[test]
    fn padding_makes_the_length_a_multiple_of_the_block() {
        let mut query = Message::query(Question::new(name("example.com"), Type::A));
        assert_eq!(query.encode_padded(128).unwrap(), query.encode().unwrap());
        query.edns = Some(Edns::default());
        let plain = query.encode().unwrap();
        assert_eq!(plain.len(), 12 + 17 + 11);
        let padded = query.encode_padded(128).unwrap();
        assert_eq!(padded.len(), 128);
        assert_eq!(Message::parse(&padded).unwrap().edns.unwrap().options, [EdnsOption::Padding(128 - 40 - 4)]);
        assert_eq!(query.encode_padded(0).unwrap(), plain);
        // A message that is a block long already when the option is in gets an empty one.
        for label in 1..=63 {
            let query = Message { edns: Some(Edns::default()), ..Message::query(Question::new(name(&"a".repeat(label)), Type::A)) };
            let padded = query.encode_padded(32).unwrap();
            assert_eq!(padded.len() % 32, 0, "{label}");
            assert!(padded.len() - query.encode().unwrap().len() <= 4 + 31, "{label}");
        }
        // Padding that is there already is left as it is.
        query.edns.as_mut().unwrap().options.push(EdnsOption::Padding(1));
        assert_eq!(query.encode_padded(128).unwrap().len(), 12 + 17 + 11 + 5);
    }

    #[test]
    fn an_opt_record_among_the_records_is_not_written() {
        let mut message = Message::query(Question::new(name("a"), Type::A));
        message.additionals.push(Record::new(Name::root(), 0, Data::Unknown { kind: Type::OPT, data: Vec::new() }));
        assert_eq!(message.encode(), Err(Error::Edns));
    }

    #[test]
    fn a_message_longer_than_messages_are_is_not_written() {
        let mut message = Message::response_to(&Message::query(Question::new(name("a"), Type::TXT)));
        message.answers = (0..300).map(|index| Record::new(name(&format!("{index}.a")), 0, Data::Txt(Txt::new(&[b'x'; 250])))).collect();
        assert_eq!(message.encode(), Err(Error::TooLong));
        assert!(message.encode_within(usize::MAX).unwrap().len() <= MAX_MESSAGE);
    }

    fn names() -> impl Strategy<Value = Name> {
        // Few labels of few letters, so that names share their ends and are compressed.
        prop::collection::vec(prop::sample::select(vec!["a", "B", "example", "Example", "com", "x-1", "\u{1}\u{ff}."]), 0..5)
            .prop_map(|labels| Name::from_labels(labels.iter().map(|label| label.as_bytes())).unwrap())
    }

    fn params() -> impl Strategy<Value = Vec<Param>> {
        let alpn = prop::collection::vec(prop::collection::vec(any::<u8>(), 1..6), 1..3).prop_map(Param::Alpn);
        let v4 = prop::collection::vec(any::<[u8; 4]>().prop_map(std::net::Ipv4Addr::from), 1..3).prop_map(Param::Ipv4Hint);
        let v6 = prop::collection::vec(any::<[u8; 16]>().prop_map(std::net::Ipv6Addr::from), 1..3).prop_map(Param::Ipv6Hint);
        let ech = prop::collection::vec(any::<u8>(), 0..20).prop_map(Param::Ech);
        let other = (8u16..70, prop::collection::vec(any::<u8>(), 0..8)).prop_map(|(key, value)| Param::Unknown { key, value });
        (prop::option::of(alpn), any::<bool>(), prop::option::of(any::<u16>()), prop::option::of(v4), prop::option::of(ech), prop::option::of(v6), prop::option::of("[a-z/{}?]{0,12}"), prop::option::of(other)).prop_map(
            |(alpn, no_default, port, v4, ech, v6, path, other)| {
                let mut params: Vec<Param> = alpn.into_iter().collect();
                // The service may only drop its default protocol when it names others.
                params.extend((no_default && !params.is_empty()).then_some(Param::NoDefaultAlpn));
                params.extend(port.map(Param::Port));
                params.extend(v4);
                params.extend(ech);
                params.extend(v6);
                params.extend(path.map(Param::DohPath));
                params.extend(other);
                params
            },
        )
    }

    fn data() -> impl Strategy<Value = Data> {
        prop_oneof![
            any::<[u8; 4]>().prop_map(|octets| Data::A(octets.into())),
            any::<[u8; 16]>().prop_map(|octets| Data::Aaaa(octets.into())),
            names().prop_map(Data::Ns),
            names().prop_map(Data::Cname),
            names().prop_map(Data::Ptr),
            (names(), names(), any::<[u32; 5]>()).prop_map(|(primary, mailbox, [serial, refresh, retry, expire, minimum])| Data::Soa(Soa { primary, mailbox, serial, refresh, retry, expire, minimum })),
            (any::<u16>(), names()).prop_map(|(preference, exchange)| Data::Mx(Mx { preference, exchange })),
            prop::collection::vec(prop::collection::vec(any::<u8>(), 0..40), 1..4).prop_map(|strings| Data::Txt(Txt(strings))),
            (any::<[u16; 3]>(), names()).prop_map(|([priority, weight, port], target)| Data::Srv(Srv { priority, weight, port, target })),
            (any::<u16>(), names(), params()).prop_map(|(priority, target, params)| Data::Svcb(Svcb { priority, target, params })),
            (any::<u16>(), names(), params()).prop_map(|(priority, target, params)| Data::Https(Svcb { priority, target, params })),
            // A type whose data is kept as bytes, with at least a byte of it.
            (prop::sample::select(vec![13u16, 43, 46, 99, 257, 65280]), prop::collection::vec(any::<u8>(), 0..40)).prop_map(|(kind, data)| Data::Unknown { kind: Type(kind), data }),
        ]
    }

    fn records() -> impl Strategy<Value = Vec<Record>> {
        prop::collection::vec((names(), 0u32..=i32::MAX as u32, data()).prop_map(|(name, ttl, data)| Record::new(name, ttl, data)), 0..6)
    }

    fn options() -> impl Strategy<Value = Vec<EdnsOption>> {
        let option = prop_oneof![
            (any::<[u8; 8]>(), prop_oneof![Just(Vec::new()), prop::collection::vec(any::<u8>(), 8..=32)]).prop_map(|(client, server)| EdnsOption::Cookie { client, server }),
            (any::<u32>(), 0u8..=32, 0u8..=32).prop_map(|(bits, source, scope)| {
                let kept = bits & u32::MAX.checked_shl(32 - u32::from(source)).unwrap_or(0);
                EdnsOption::ClientSubnet { address: std::net::IpAddr::V4(kept.into()), source, scope }
            }),
            (any::<u128>(), 0u8..=128, 0u8..=128).prop_map(|(bits, source, scope)| {
                let kept = bits & u128::MAX.checked_shl(128 - u32::from(source)).unwrap_or(0);
                EdnsOption::ClientSubnet { address: std::net::IpAddr::V6(kept.into()), source, scope }
            }),
            prop::option::of(any::<u16>()).prop_map(EdnsOption::KeepAlive),
            (0u16..40).prop_map(EdnsOption::Padding),
            (any::<u16>(), "[a-z ]{0,12}").prop_map(|(code, text)| EdnsOption::ExtendedError { code, text }),
            (prop::sample::select(vec![3u16, 9, 65001]), prop::collection::vec(any::<u8>(), 0..10)).prop_map(|(code, data)| EdnsOption::Unknown { code, data }),
        ];
        prop::collection::vec(option, 0..4)
    }

    fn messages() -> impl Strategy<Value = Message> {
        let header = (any::<u16>(), any::<[bool; 7]>(), 0u8..16, 0u16..4096);
        let edns = prop::option::of((any::<u16>(), any::<u8>(), any::<bool>(), options()).prop_map(|(udp_size, version, dnssec_ok, options)| Edns { udp_size, version, dnssec_ok, options }));
        let questions = prop::collection::vec((names(), any::<u16>(), any::<u16>()).prop_map(|(name, kind, class)| Question { name, kind: Type(kind), class: Class(class) }), 0..3);
        (header, edns, questions, records(), records(), records()).prop_map(|((id, flags, opcode, rcode), edns, questions, answers, authorities, additionals)| Message {
            id,
            response: flags[0],
            opcode: Opcode(opcode),
            authoritative: flags[1],
            truncated: flags[2],
            recursion_desired: flags[3],
            recursion_available: flags[4],
            authentic_data: flags[5],
            checking_disabled: flags[6],
            // Without an OPT record there is room for four bits.
            rcode: Rcode(if edns.is_some() { rcode } else { rcode & 0xf }),
            questions,
            answers,
            authorities,
            additionals,
            edns,
        })
    }

    proptest! {
        #[test]
        fn any_message_survives_the_wire(message in messages()) {
            let bytes = message.encode().unwrap();
            let read = Message::parse(&bytes).unwrap();
            prop_assert_eq!(&read, &message);
            // Names keep their case through compression.
            let cases = |message: &Message| message.questions.iter().map(|question| question.name.to_string()).chain(message.answers.iter().map(|record| record.name.to_string())).collect::<Vec<_>>();
            prop_assert_eq!(cases(&read), cases(&message));
            prop_assert_eq!(read.encode().unwrap(), bytes);
        }

        #[test]
        fn any_limit_gives_a_message_within_it(message in messages(), limit in 0usize..600) {
            if let Ok(bytes) = message.encode_within(limit) {
                prop_assert!(bytes.len() <= limit);
                let read = Message::parse(&bytes).unwrap();
                let full = message.encode().unwrap().len() <= limit;
                prop_assert_eq!(read == message, full);
                // What is there is a start of what was to be written.
                prop_assert_eq!(&read.answers[..], &message.answers[..read.answers.len()]);
                prop_assert_eq!(&read.authorities[..], &message.authorities[..read.authorities.len()]);
                prop_assert_eq!(&read.additionals[..], &message.additionals[..read.additionals.len()]);
                prop_assert_eq!(&read.edns, &message.edns);
                if read.answers.len() < message.answers.len() || read.authorities.len() < message.authorities.len() {
                    prop_assert!(read.truncated);
                }
            }
        }

        #[test]
        fn no_bytes_make_reading_fail_in_another_way_than_with_an_error(bytes in prop::collection::vec(any::<u8>(), 0..300)) {
            if let Ok(message) = Message::parse(&bytes) {
                // What was read is written and read again as the same.
                let again = message.encode().unwrap();
                prop_assert_eq!(Message::parse(&again).unwrap(), message);
            }
        }

        #[test]
        fn a_message_with_bytes_changed_is_read_or_refused(message in messages(), changes in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>()), 1..4)) {
            let mut bytes = message.encode().unwrap();
            for (at, byte) in changes {
                let at = at.index(bytes.len());
                bytes[at] = byte;
            }
            if let Ok(read) = Message::parse(&bytes) {
                let again = read.encode().unwrap();
                prop_assert_eq!(Message::parse(&again).unwrap(), read);
            }
        }
    }

    #[test]
    fn the_words_of_an_error_come_with_the_response() {
        let mut response = Message::response_to(&Message::query(Question::new(name("example.com"), Type::A)));
        response.rcode = Rcode::SERVFAIL;
        response.edns = Some(Edns { options: vec![EdnsOption::ExtendedError { code: ede::NO_REACHABLE_AUTHORITY, text: "no server answered".to_owned() }], ..Edns::default() });
        let read = Message::parse(&response.encode().unwrap()).unwrap();
        assert_eq!(read.edns.unwrap().extended_errors().collect::<Vec<_>>(), [(22, "no server answered")]);
    }
}
