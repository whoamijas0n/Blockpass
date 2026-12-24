use rand::{rngs::OsRng, seq::SliceRandom, Rng};
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasswordGenMode {
    Random,
    Passphrase,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswordGenOptions {
    pub mode: PasswordGenMode,
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub exclude_ambiguous: bool,
    pub words: usize,
    pub separator: char,
    pub capitalize: bool,
    pub include_number: bool,
}

impl Default for PasswordGenOptions {
    fn default() -> Self {
        Self {
            mode: PasswordGenMode::Random,
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            exclude_ambiguous: false,
            words: 5,
            separator: '-',
            capitalize: true,
            include_number: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrengthLevel {
    MuyDebil,
    Debil,
    Aceptable,
    Fuerte,
    MuyFuerte,
}

impl StrengthLevel {
    pub fn label(self) -> &'static str {
        match self {
            Self::MuyDebil => "Muy débil",
            Self::Debil => "Débil",
            Self::Aceptable => "Aceptable",
            Self::Fuerte => "Fuerte",
            Self::MuyFuerte => "Muy fuerte",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PasswordStrength {
    pub bits: f64,
    pub score: StrengthLevel,
    pub ratio: f64,
    pub label: &'static str,
}

const LOWER: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const LOWER_NO_AMB: &[u8] = b"abcdefghijkmnpqrstuvwxyz";
const UPPER: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const UPPER_NO_AMB: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const DIGITS_NO_AMB: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}|:;,.<>?/";

pub fn generate_password(opts: &PasswordGenOptions) -> Zeroizing<String> {
    match opts.mode {
        PasswordGenMode::Random => generate_random(opts),
        PasswordGenMode::Passphrase => generate_passphrase(opts),
    }
}

fn generate_random(opts: &PasswordGenOptions) -> Zeroizing<String> {
    let mut pools: Vec<&[u8]> = Vec::new();
    if opts.lowercase {
        pools.push(if opts.exclude_ambiguous {
            LOWER_NO_AMB
        } else {
            LOWER
        });
    }
    if opts.uppercase {
        pools.push(if opts.exclude_ambiguous {
            UPPER_NO_AMB
        } else {
            UPPER
        });
    }
    if opts.digits {
        pools.push(if opts.exclude_ambiguous {
            DIGITS_NO_AMB
        } else {
            DIGITS
        });
    }
    if opts.symbols {
        pools.push(SYMBOLS);
    }
    if pools.is_empty() {
        pools.push(LOWER);
        pools.push(DIGITS);
    }

    let length = opts.length.clamp(8, 128).max(pools.len());
    let mut all_chars: Vec<u8> = Vec::new();
    for p in &pools {
        all_chars.extend_from_slice(p);
    }

    let mut rng = OsRng;
    let mut out: Vec<u8> = Vec::with_capacity(length);
    // Guarantee at least one character from each enabled class.
    for pool in &pools {
        let idx = rng.gen_range(0..pool.len());
        out.push(pool[idx]);
    }
    while out.len() < length {
        let idx = rng.gen_range(0..all_chars.len());
        out.push(all_chars[idx]);
    }
    out.shuffle(&mut rng);

    let s = String::from_utf8(out).unwrap_or_default();
    Zeroizing::new(s)
}

fn generate_passphrase(opts: &PasswordGenOptions) -> Zeroizing<String> {
    let word_count = opts.words.clamp(4, 10);
    let mut rng = OsRng;
    let mut parts: Vec<String> = Vec::with_capacity(word_count);

    for _ in 0..word_count {
        let w = WORDLIST[rng.gen_range(0..WORDLIST.len())];
        if opts.capitalize {
            let mut chars = w.chars();
            let cap = match chars.next() {
                Some(first) => format!("{}{}", first.to_ascii_uppercase(), chars.as_str()),
                None => String::new(),
            };
            parts.push(cap);
        } else {
            parts.push(w.to_string());
        }
    }

    if opts.include_number && !parts.is_empty() {
        let pos = rng.gen_range(0..parts.len());
        let num = rng.gen_range(10..1000);
        parts[pos].push_str(&num.to_string());
    }

    let sep = opts.separator.to_string();
    Zeroizing::new(parts.join(&sep))
}

pub fn evaluate_strength(password: &str) -> PasswordStrength {
    if password.is_empty() {
        return PasswordStrength {
            bits: 0.0,
            score: StrengthLevel::MuyDebil,
            ratio: 0.0,
            label: StrengthLevel::MuyDebil.label(),
        };
    }

    let mut has_lower = false;
    let mut has_upper = false;
    let mut has_digit = false;
    let mut has_symbol = false;
    let mut has_unicode = false;
    let mut unique_chars = std::collections::HashSet::new();

    for ch in password.chars() {
        unique_chars.insert(ch);
        if ch.is_ascii_lowercase() {
            has_lower = true;
        } else if ch.is_ascii_uppercase() {
            has_upper = true;
        } else if ch.is_ascii_digit() {
            has_digit = true;
        } else if ch.is_ascii_punctuation() || ch == ' ' {
            has_symbol = true;
        } else {
            has_unicode = true;
        }
    }

    let mut pool = 0usize;
    if has_lower {
        pool += 26;
    }
    if has_upper {
        pool += 26;
    }
    if has_digit {
        pool += 10;
    }
    if has_symbol {
        pool += 33;
    }
    if has_unicode {
        pool += 100;
    }
    let pool = pool.max(1) as f64;
    let len = password.chars().count() as f64;

    let mut bits = len * pool.log2();

    // Penalize low uniqueness (repeated characters like "aaaaaaaa").
    let unique_ratio = (unique_chars.len() as f64) / len;
    if unique_ratio < 0.6 {
        bits *= (unique_ratio / 0.6).max(0.25);
    }

    // Penalize sequential runs (abc, 123, zyx).
    let chars: Vec<char> = password.chars().collect();
    let mut seq_runs = 0usize;
    for w in chars.windows(3) {
        let a = w[0] as i64;
        let b = w[1] as i64;
        let c = w[2] as i64;
        if (b - a == 1 && c - b == 1) || (a - b == 1 && b - c == 1) || (a == b && b == c) {
            seq_runs += 1;
        }
    }
    bits = (bits - (seq_runs as f64) * 6.0).max(0.0);

    // Penalize well-known weak words/patterns.
    let lower = password.to_ascii_lowercase();
    const WEAK_PATTERNS: &[&str] = &[
        "password",
        "contrase",
        "123456",
        "qwerty",
        "admin",
        "letmein",
        "welcome",
        "blockpass",
        "000000",
        "111111",
    ];
    for pat in WEAK_PATTERNS {
        if lower.contains(pat) {
            bits *= 0.45;
            break;
        }
    }

    let score = if bits < 28.0 {
        StrengthLevel::MuyDebil
    } else if bits < 45.0 {
        StrengthLevel::Debil
    } else if bits < 65.0 {
        StrengthLevel::Aceptable
    } else if bits < 85.0 {
        StrengthLevel::Fuerte
    } else {
        StrengthLevel::MuyFuerte
    };

    PasswordStrength {
        bits,
        score,
        ratio: (bits / 100.0).clamp(0.0, 1.0),
        label: score.label(),
    }
}

/// Curated unique ASCII wordlist (>9.2 bits of CSPRNG entropy per word).
pub const WORDLIST: &[&str] = &[
    "abaco", "abeja", "abeto", "abismo", "abrazo", "acero", "acorde", "activo",
    "acuario", "adagio", "adobe", "aereo", "agate", "agil", "agosto", "agua",
    "aguila", "aire", "ajedrez", "alambre", "alamo", "alba", "aldea", "alerta",
    "alga", "alivio", "alma", "alondra", "alpaca", "altar", "altura", "aluminio",
    "amapola", "ambar", "amiga", "amigo", "ancla", "andino", "anexo", "angel",
    "angulo", "anillo", "animo", "antena", "antiguo", "apice", "apolo", "arado",
    "arandano", "arbol", "arcilla", "arco", "ardilla", "arena", "aroma", "arpa",
    "arroyo", "arte", "artico", "asado", "ascenso", "asfalto", "astro", "atardecer",
    "atlas", "atomo", "audio", "aula", "aurora", "avance", "avena", "avestruz",
    "avion", "aviso", "azahar", "azotea", "azucar", "azul", "babor", "bahia",
    "baile", "balanza", "balcon", "ballena", "balsa", "bambu", "banco", "bandera",
    "barco", "barniz", "barro", "basalto", "base", "baston", "bateria", "baul",
    "baya", "bazar", "beca", "belen", "berilo", "beso", "betun", "bicho",
    "biela", "bigote", "billete", "binario", "bioma", "bisagra", "bisonte", "blanco",
    "bloque", "blusa", "bocado", "bocina", "bodega", "boina", "bolero", "boleto",
    "bolsa", "bomba", "bonanza", "borde", "bosque", "bota", "botella", "boton",
    "boveda", "brasa", "brazo", "brecha", "brillo", "brisa", "broche", "broma",
    "bronce", "brote", "brujula", "bruma", "buho", "bujia", "bulto", "buque",
    "burbuja", "burro", "buscar", "butaca", "buzon", "caballo", "cabina", "cable",
    "cabo", "cabra", "cacao", "cactus", "cadena", "cadera", "cafe", "caja",
    "calabaza", "calado", "caldera", "calido", "caliza", "calma", "calor", "calzado",
    "camara", "camello", "camino", "camisa", "campana", "campo", "canal", "canario",
    "canasta", "candado", "candil", "canela", "canguro", "canoa", "canon", "canto",
    "caoba", "capa", "capilla", "capitan", "capsula", "captura", "caracol", "carbon",
    "cardo", "carga", "caribe", "carisma", "carmen", "carne", "carpa", "carrera",
    "carro", "carta", "cartera", "casa", "cascada", "casco", "casero", "casilla",
    "castillo", "castor", "catalejo", "caucho", "caudal", "causa", "caverna", "cazador",
    "cebada", "cebra", "cedro", "ceiba", "celda", "celeste", "cemento", "cena",
    "ceniza", "centauro", "centro", "cepillo", "cera", "cerca", "cereal", "cereza",
    "cerro", "cerrojo", "cesped", "cesta", "cetro", "chaleco", "chamizo", "charco",
    "charla", "chasis", "cheque", "chico", "chile", "chispas", "chivo", "choque",
    "chorro", "choza", "ciclo", "ciclope", "cielo", "ciencia", "ciervo", "cifra",
    "cigarra", "cilindro", "cima", "cincel", "cine", "cinta", "cintura", "cipres",
    "circo", "circulo", "ciruela", "cisne", "cita", "ciudad", "civico", "claro",
    "clase", "clavel", "clave", "clavo", "clima", "clip", "cloro", "club",
    "cobalto", "cobre", "cobija", "coche", "cocina", "coco", "codigo", "codo",
    "cofre", "cohete", "cojin", "colina", "collar", "colmena", "color", "columna",
    "cometa", "comida", "comodo", "compas", "compra", "comun", "concha", "condor",
    "conejo", "confiar", "congreso", "cono", "consejo", "consola", "contar", "control",
    "copa", "copia", "copla", "coral", "coraza", "corbata", "corcho", "cordel",
    "cordero", "cordoba", "corona", "corral", "correo", "correr", "corsario", "corte",
    "corteza", "cortina", "coser", "cosmos", "costa", "costura", "cotizar", "coto",
    "craneo", "crater", "crecer", "credito", "crema", "cresta", "criado", "criollo",
    "cripta", "crisis", "cristal", "cromo", "cronica", "croquis", "cruce", "crudo",
    "cruzar", "cuaderno", "cuadro", "cuarzo", "cuarto", "cuatro", "cubeta", "cubico",
    "cubo", "cuchara", "cuello", "cuenca", "cuenta", "cuento", "cuerda", "cuero",
    "cuervo", "cuesta", "cueva", "cuidar", "culpa", "cultivo", "cultura", "cumbre",
    "cuna", "cuota", "cupula", "curar", "curioso", "curso", "curva", "custodia",
    "daga", "dalia", "dama", "danza", "dardo", "datil", "dato", "debajo",
    "debate", "deber", "decada", "decano", "decidir", "decimo", "declive", "decorar",
    "dedal", "dedo", "defensa", "dejar", "delfin", "delgado", "delicia", "delta",
    "demanda", "demora", "denso", "dentro", "deporte", "derecho", "deriva", "desafiar",
    "desayuno", "descanso", "deseo", "desfile", "desierto", "despeje", "despensa", "destino",
    "detalle", "detener", "deuda", "devolver", "diablo", "diadema", "dialogo", "diamante",
    "diana", "diario", "dibujo", "dicha", "diente", "diestra", "dieta", "difuso",
    "digital", "digno", "dilema", "dinamo", "dinero", "diodo", "diosa", "diploma",
    "dique", "directo", "disco", "diseno", "disparo", "distante", "diurno", "divan",
    "diverso", "dividir", "divisa", "doblar", "doble", "doce", "docente", "docil",
    "doctor", "dogma", "dolar", "dolmen", "dolor", "domador", "domingo", "dominio",
    "donar", "doncella", "dorado", "dormir", "dorso", "dosel", "dosis", "dotar",
    "dragon", "drama", "drenaje", "droga", "ducha", "duda", "duelo", "duende",
    "dueno", "dulce", "duna", "dupla", "duque", "durar", "durazno", "dureza",
    "duro", "ebano", "eclipse", "eco", "ecuador", "edad", "edicion", "edificio",
    "editor", "educar", "efecto", "eficaz", "egida", "ejemplo", "eje", "elasto",
    "elegir", "elemento", "elenco", "elevar", "elfo", "elipse", "elite", "elixir",
    "elogio", "embalse", "emblema", "emisor", "emocion", "empate", "empeno", "empresa",
    "enano", "encaje", "encanto", "encina", "enclave", "encuesta", "energia", "enero",
    "enfoque", "enigma", "enlace", "enorme", "ensayo", "ensena", "entero", "entidad",
    "entorno", "entrada", "entregar", "envase", "enviar", "envio", "enzima", "epico",
    "epoca", "equipo", "equino", "equis", "era", "erizo", "ermita", "error",
    "escala", "escape", "escena", "escoba", "escolar", "escolta", "escopeta", "escribir",
    "escudo", "escuela", "esencia", "esfera", "esfinge", "esfuerzo", "eslabon", "esmalte",
    "esmero", "espacio", "espada", "espalda", "espanto", "espejo", "espera", "espesor",
    "espia", "espiga", "espina", "espuma", "esquina", "establo", "estaca", "estadio",
];
