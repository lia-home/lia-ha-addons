"""LE RELAIS VIDÉO DE LA MAISON (07/12) : un petit serveur TURN (RFC 8656), servi DANS une session Lia Cloud.

Dehors, la caméra Matter et le téléphone ne se joignent pas en direct (box, opérateur 4G). Le lecteur vidéo du
téléphone (WebRTC) sait passer par un relais TURN : l'app lui en montre un sur 127.0.0.1, qui n'est qu'un tuyau
vers cette session ; le relais lui-même est ICI, dans la maison, sur le réseau de la caméra. La vidéo va donc :
caméra → module (réseau de la maison) → session chiffrée Lia Cloud → téléphone. Le relais du cloud ne voit que
des octets chiffrés, comme pour Home Assistant.

Le flux reçu est celui de TURN sur TCP (RFC 8656 § 3.6, RFC 5766) : des messages STUN et des ChannelData
(longueur arrondie à 4 octets), les uns derrière les autres. Ce qui est servi, et rien d'autre :
- Binding, Allocate (UDP seulement), Refresh, CreatePermission, ChannelBind ; Send et Data ; ChannelData ;
- l'authentification « long terme » (RFC 8489 § 9.2) : la clé vaut MD5(utilisateur:royaume:secret), donnée par le
  téléphone à l'ouverture de la session ; chaque réponse à une demande authentifiée porte MESSAGE-INTEGRITY ;
- IPv4 seulement ; les pairs permis sont ceux du réseau de la maison (adresses privées et locales au lien),
  jamais Internet : le relais ne sert qu'à joindre la caméra.
"""
import asyncio
import hashlib
import hmac
import ipaddress
import os
import socket
import struct
from typing import Callable, Dict, Optional, Tuple

MAGIC = 0x2112A442
ROYAUME = "lia"

# Méthodes et classes (RFC 8489 § 5, RFC 8656 § 18).
BINDING, ALLOCATE, REFRESH, SEND, DATA, CREATE_PERMISSION, CHANNEL_BIND = 0x001, 0x003, 0x004, 0x006, 0x007, 0x008, 0x009
DEMANDE, INDICATION, SUCCES, ERREUR = 0x0000, 0x0010, 0x0100, 0x0110

# Attributs.
A_USERNAME, A_MESSAGE_INTEGRITY, A_ERROR_CODE = 0x0006, 0x0008, 0x0009
A_CHANNEL_NUMBER, A_LIFETIME, A_XOR_PEER_ADDRESS, A_DATA = 0x000C, 0x000D, 0x0012, 0x0013
A_REALM, A_NONCE, A_XOR_RELAYED_ADDRESS, A_REQUESTED_TRANSPORT = 0x0014, 0x0015, 0x0016, 0x0019
A_XOR_MAPPED_ADDRESS, A_FINGERPRINT = 0x0020, 0x8028

DUREE = 600  # la durée d'une allocation, en secondes
UDP = 17


def type_de(methode: int, classe: int) -> int:
    """Le type d'un message STUN : les bits de la méthode et de la classe entrelacés (RFC 8489 § 5)."""
    return (methode & 0x000F) | ((methode & 0x0070) << 1) | ((methode & 0x0F80) << 2) | classe


def methode_et_classe(t: int) -> Tuple[int, int]:
    return (t & 0x000F) | ((t & 0x00E0) >> 1) | ((t & 0x3E00) >> 2), t & 0x0110


def xor_adresse(ip: str, port: int) -> bytes:
    """Une adresse IPv4 « XOR » (RFC 8489 § 14.2)."""
    a = struct.unpack("!I", socket.inet_aton(ip))[0] ^ MAGIC
    return struct.pack("!BBHI", 0, 0x01, port ^ (MAGIC >> 16), a)


def lire_xor_adresse(v: bytes) -> Optional[Tuple[str, int]]:
    if len(v) < 8 or v[1] != 0x01:
        return None  # IPv6 : non servi
    port = struct.unpack("!H", v[2:4])[0] ^ (MAGIC >> 16)
    a = struct.unpack("!I", v[4:8])[0] ^ MAGIC
    return socket.inet_ntoa(struct.pack("!I", a)), port


class Message:
    """Un message STUN lu : son type, son identifiant, ses attributs dans l'ordre, et ses octets bruts."""

    def __init__(self, typ: int, tid: bytes, attrs, brut: bytes):
        self.methode, self.classe = methode_et_classe(typ)
        self.tid = tid
        self.attrs = attrs  # [(type, valeur, début de l'attribut dans brut)]
        self.brut = brut

    def attr(self, t: int) -> Optional[bytes]:
        for a, v, _ in self.attrs:
            if a == t:
                return v
        return None


def lire_message(brut: bytes) -> Optional[Message]:
    if len(brut) < 20:
        return None
    typ, longueur, magic = struct.unpack("!HHI", brut[:8])
    if magic != MAGIC or typ & 0xC000 or len(brut) != 20 + longueur:
        return None
    attrs, i = [], 20
    while i + 4 <= len(brut):
        a, l = struct.unpack("!HH", brut[i:i + 4])
        if i + 4 + l > len(brut):
            return None
        attrs.append((a, brut[i + 4:i + 4 + l], i))
        i += 4 + l + (-l % 4)
    return Message(typ, brut[8:20], attrs, brut)


def ecrire_message(methode: int, classe: int, tid: bytes, attrs, cle: Optional[bytes] = None) -> bytes:
    """Un message STUN ; avec [cle], suivi de MESSAGE-INTEGRITY (HMAC-SHA1, RFC 8489 § 14.5)."""
    corps = b""
    for a, v in attrs:
        corps += struct.pack("!HH", a, len(v)) + v + b"\x00" * (-len(v) % 4)
    entete = lambda n: struct.pack("!HHI", type_de(methode, classe), n, MAGIC) + tid
    if cle is None:
        return entete(len(corps)) + corps
    # La longueur annoncée compte déjà l'attribut d'intégrité (24 octets) quand on calcule son HMAC.
    mac = hmac.new(cle, entete(len(corps) + 24) + corps, hashlib.sha1).digest()
    return entete(len(corps) + 24) + corps + struct.pack("!HH", A_MESSAGE_INTEGRITY, 20) + mac


def integrite_valide(m: Message, cle: bytes) -> bool:
    for a, v, debut in m.attrs:
        if a == A_MESSAGE_INTEGRITY:
            avant = m.brut[:debut]
            entete = avant[:2] + struct.pack("!H", debut - 20 + 24) + avant[4:20]
            attendu = hmac.new(cle, entete + avant[20:], hashlib.sha1).digest()
            return hmac.compare_digest(attendu, v)
    return False


def pair_permis(ip: str) -> bool:
    """Le réseau de la maison seulement : adresses privées ou locales au lien, jamais Internet ni la boucle."""
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return a.version == 4 and (a.is_private or a.is_link_local) and not a.is_loopback and not a.is_unspecified


def ip_de_la_maison() -> str:
    """L'adresse de cette machine sur le réseau de la maison (celle de la route par défaut ; aucun paquet ne part)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"


class _Pairs(asyncio.DatagramProtocol):
    def __init__(self, recu):
        self._recu = recu

    def datagram_received(self, data, addr):
        self._recu(data, addr)


class ServeurTurn:
    """Le relais TURN d'UNE session : une allocation au plus, nourrie par le flux TCP que le téléphone envoie."""

    def __init__(self, utilisateur: str, secret: str, envoyer: Callable[[bytes], "asyncio.Future"],
                 permis: Callable[[str], bool] = pair_permis, ip_relais: Callable[[], str] = ip_de_la_maison):
        self._utilisateur = utilisateur
        self._cle = hashlib.md5(("%s:%s:%s" % (utilisateur, ROYAUME, secret)).encode()).digest()
        self._envoyer = envoyer
        self._permis = permis
        self._ip_relais = ip_relais
        self._nonce = os.urandom(12).hex().encode()
        self._tampon = b""
        self._udp: Optional[asyncio.DatagramTransport] = None
        self._adresse_relais: Optional[Tuple[str, int]] = None
        self._permissions = set()
        self._canaux: Dict[int, Tuple[str, int]] = {}
        self._canal_de: Dict[Tuple[str, int], int] = {}
        self._file: "asyncio.Queue[bytes]" = asyncio.Queue()

    # ── Le flux venu du téléphone ──────────────────────────────────────────────────────────────────

    async def recevoir(self, octets: bytes) -> None:
        """Des octets du flux TCP du téléphone, dans l'ordre ; les messages complets sont servis."""
        self._tampon += octets
        while len(self._tampon) >= 4:
            premier = self._tampon[0]
            longueur = struct.unpack("!H", self._tampon[2:4])[0]
            if premier & 0xC0 == 0x00:  # un message STUN
                total = 20 + longueur
                if len(self._tampon) < total:
                    return
                brut, self._tampon = self._tampon[:total], self._tampon[total:]
                await self._message(brut)
            elif premier & 0xC0 == 0x40:  # ChannelData, arrondi à 4 octets sur TCP
                total = 4 + longueur + (-longueur % 4)
                if len(self._tampon) < total:
                    return
                bloc, self._tampon = self._tampon[:total], self._tampon[total:]
                canal = struct.unpack("!H", bloc[:2])[0]
                pair = self._canaux.get(canal)
                if pair is not None and self._udp is not None:
                    self._udp.sendto(bloc[4:4 + longueur], pair)
            else:
                self._tampon = b""  # le flux n'est plus lisible : on oublie
                return

    async def _message(self, brut: bytes) -> None:
        m = lire_message(brut)
        if m is None:
            return
        if m.classe == INDICATION and m.methode == SEND:
            self._send(m)
            return
        if m.classe != DEMANDE:
            return
        if m.methode == BINDING:
            await self._envoyer(ecrire_message(BINDING, SUCCES, m.tid, [(A_XOR_MAPPED_ADDRESS, xor_adresse("127.0.0.1", 0))]))
            return
        if not self._authentifiee(m):
            await self._envoyer(ecrire_message(m.methode, ERREUR, m.tid, [
                (A_ERROR_CODE, struct.pack("!HBB", 0, 4, 1) + b"Unauthorized"),
                (A_REALM, ROYAUME.encode()), (A_NONCE, self._nonce)]))
            return
        if m.methode == ALLOCATE:
            await self._allouer(m)
        elif m.methode == REFRESH:
            duree = m.attr(A_LIFETIME)
            if duree is not None and struct.unpack("!I", duree)[0] == 0:
                self.fermer()
            await self._succes(m, [(A_LIFETIME, struct.pack("!I", 0 if self._udp is None else DUREE))])
        elif m.methode == CREATE_PERMISSION:
            pairs = [lire_xor_adresse(v) for a, v, _ in m.attrs if a == A_XOR_PEER_ADDRESS]
            if not pairs or any(p is None or not self._permis(p[0]) for p in pairs):
                await self._erreur(m, 403, b"Forbidden")
                return
            self._permissions.update(ip for ip, _ in pairs)
            await self._succes(m, [])
        elif m.methode == CHANNEL_BIND:
            numero, pair = m.attr(A_CHANNEL_NUMBER), lire_xor_adresse(m.attr(A_XOR_PEER_ADDRESS) or b"")
            canal = struct.unpack("!H", numero[:2])[0] if numero and len(numero) >= 2 else 0
            if pair is None or not 0x4000 <= canal <= 0x4FFF or not self._permis(pair[0]):
                await self._erreur(m, 400, b"Bad Request")
                return
            self._canaux[canal], self._canal_de[pair] = pair, canal
            self._permissions.add(pair[0])
            await self._succes(m, [])
        else:
            await self._erreur(m, 400, b"Bad Request")

    def _authentifiee(self, m: Message) -> bool:
        nom = m.attr(A_USERNAME)
        return nom is not None and nom.decode("utf-8", "replace") == self._utilisateur \
            and m.attr(A_NONCE) == self._nonce and integrite_valide(m, self._cle)

    async def _succes(self, m: Message, attrs) -> None:
        await self._envoyer(ecrire_message(m.methode, SUCCES, m.tid, attrs, self._cle))

    async def _erreur(self, m: Message, code: int, raison: bytes) -> None:
        await self._envoyer(ecrire_message(m.methode, ERREUR, m.tid, [
            (A_ERROR_CODE, struct.pack("!HBB", 0, code // 100, code % 100) + raison)], self._cle))

    async def _allouer(self, m: Message) -> None:
        transport = m.attr(A_REQUESTED_TRANSPORT)
        if transport is None or transport[0] != UDP:
            await self._erreur(m, 442, b"Unsupported Transport Protocol")
            return
        if self._udp is None:
            boucle = asyncio.get_running_loop()
            self._udp, _ = await boucle.create_datagram_endpoint(lambda: _Pairs(self._depuis_un_pair), local_addr=("0.0.0.0", 0))
            self._adresse_relais = (self._ip_relais(), self._udp.get_extra_info("sockname")[1])
        await self._succes(m, [
            (A_XOR_RELAYED_ADDRESS, xor_adresse(*self._adresse_relais)),
            (A_XOR_MAPPED_ADDRESS, xor_adresse("127.0.0.1", 0)),
            (A_LIFETIME, struct.pack("!I", DUREE)),
        ])

    def _send(self, m: Message) -> None:
        pair, donnees = lire_xor_adresse(m.attr(A_XOR_PEER_ADDRESS) or b""), m.attr(A_DATA)
        if pair is not None and donnees is not None and pair[0] in self._permissions and self._udp is not None:
            self._udp.sendto(donnees, pair)

    # ── Ce que les pairs (la caméra) envoient ─────────────────────────────────────────────────────

    def _depuis_un_pair(self, data: bytes, addr) -> None:
        pair = (addr[0], addr[1])
        if pair[0] not in self._permissions:
            return
        canal = self._canal_de.get(pair)
        if canal is not None:
            bloc = struct.pack("!HH", canal, len(data)) + data + b"\x00" * (-len(data) % 4)
        else:
            bloc = ecrire_message(DATA, INDICATION, os.urandom(12), [(A_XOR_PEER_ADDRESS, xor_adresse(*pair)), (A_DATA, data)])
        self._file.put_nowait(bloc)

    async def vers_le_telephone(self) -> None:
        """Renvoie au téléphone, dans l'ordre, ce que les pairs envoient — jusqu'à l'annulation."""
        while True:
            await self._envoyer(await self._file.get())

    def fermer(self) -> None:
        if self._udp is not None:
            self._udp.close()
            self._udp = None
