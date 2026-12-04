# -*- encoding: utf-8 -*-
"""
tests.app.agenting module

"""
import time

from hio.base import doing, tyming

from keri import kering, core
from keri.core import coring, serdering
from keri.core.coring import Seqner
from keri.help import nowIso8601
from keri.app import habbing, indirecting, agenting, directing
from keri.db import dbing
from keri.vdr import eventing, viring


def test_withness_receiptor(seeder):
    with habbing.openHby(name="wan", salt=core.Salter(raw=b'wann-the-witness').qb64) as wanHby, \
            habbing.openHby(name="wil", salt=core.Salter(raw=b'will-the-witness').qb64) as wilHby, \
            habbing.openHby(name="wes", salt=core.Salter(raw=b'wess-the-witness').qb64) as wesHby, \
            habbing.openHby(name="pal", salt=core.Salter(raw=b'0123456789abcdef').qb64) as palHby:

        wanDoers = indirecting.setupWitness(alias="wan", hby=wanHby, tcpPort=5632, httpPort=5642)
        wilDoers = indirecting.setupWitness(alias="wil", hby=wilHby, tcpPort=5633, httpPort=5643)
        wesDoers = indirecting.setupWitness(alias="wes", hby=wesHby, tcpPort=5634, httpPort=5644)

        wanHab = wanHby.habByName(name="wan")
        wilHab = wilHby.habByName(name="wil")
        wesHab = wesHby.habByName(name="wes")
        seeder.seedWitEnds(palHby.db, witHabs=[wanHab, wilHab, wesHab], protocols=[kering.Schemes.tcp])

        rctDoer = ReceiptDoer(hby=palHby, wanHab=wanHab, wilHab=wilHab, wesHab=wesHab)

        limit = 5.0
        tock = 0.03125
        doers = wanDoers + wilDoers + wesDoers + [rctDoer]
        doist = doing.Doist(limit=limit, tock=tock, doers=doers)
        doist.enter()
        tymer = tyming.Tymer(tymth=doist.tymen(), duration=doist.limit)

        while not (rctDoer.done or tymer.expired):
            doist.recur()
            time.sleep(doist.tock)

        doist.exit()

        assert rctDoer.done is True


class ReceiptDoer(doing.DoDoer):
    """ Test scenario of witness receipts. """

    def __init__(self, hby, wanHab, wilHab, wesHab):
        self.hby = hby
        self.wanHab = wanHab
        self.wilHab = wilHab
        self.wesHab = wesHab

        super(ReceiptDoer, self).__init__(doers=[doing.doify(self.testDo)])

    def testDo(self, tymth, tock=0.0, **kwa):
        """ Execute a series of kli commands for this test scenario """
        # enter context
        self.wind(tymth)
        self.tock = tock
        _ = (yield self.tock)

        palHab = self.hby.makeHab(name="pal", wits=[self.wanHab.pre, self.wilHab.pre], transferable=True)

        witDoer = agenting.WitnessReceiptor(hby=self.hby)
        witDoer.msgs.append(dict(pre=palHab.pre))
        self.extend([witDoer])

        kev = palHab.kever
        ser = kev.serder
        dgkey = dbing.dgKey(ser.preb, ser.saidb)

        while True:
            wilWigs = self.wilHab.db.getWigs(dgkey)
            wanWigs = self.wanHab.db.getWigs(dgkey)
            if len(wilWigs) == 2 and len(wanWigs) == 2:
                break
            yield self.tock

        # Controller should send endpoints between witnesses.  Check for Endpoints for each other:
        keys = (self.wanHab.pre, kering.Schemes.tcp)
        said = self.wilHab.db.lans.get(keys=keys)
        assert said is not None
        keys = (self.wilHab.pre, kering.Schemes.tcp)
        said = self.wanHab.db.lans.get(keys=keys)
        assert said is not None

        palHab.rotate(adds=[self.wesHab.pre])

        witDoer.msgs.append(dict(pre=palHab.pre, sn=1))

        kev = palHab.kever
        ser = kev.serder
        dgkey = dbing.dgKey(ser.preb, ser.saidb)

        while True:
            wilWigs = self.wilHab.db.getWigs(dgkey)
            wanWigs = self.wanHab.db.getWigs(dgkey)
            wesWigs = self.wesHab.db.getWigs(dgkey)
            if len(wilWigs) == 3 and len(wanWigs) == 3 and len(wesWigs) == 3:
                break
            yield self.tock

        self.remove([witDoer])
        return True


def test_witness_sender(seeder):
    with habbing.openHby(name="wan", salt=core.Salter(raw=b'wann-the-witness').qb64) as wanHby, \
            habbing.openHby(name="wil", salt=core.Salter(raw=b'will-the-witness').qb64) as wilHby, \
            habbing.openHby(name="wes", salt=core.Salter(raw=b'wess-the-witness').qb64) as wesHby, \
            habbing.openHby(name="pal", salt=core.Salter(raw=b'0123456789abcdef').qb64) as palHby:

        # looks like bad magic value in seeder is causing this to fail
        pdoer = PublishDoer(wanHby, wilHby, wesHby, palHby, seeder)
        directing.runController(doers=[pdoer], expire=15.0)
        assert pdoer.done is True


class PublishDoer(doing.DoDoer):

    def __init__(self, wanHby, wilHby, wesHby, palHby, seeder):
        wanDoers = indirecting.setupWitness(alias="wan", hby=wanHby, tcpPort=5632, httpPort=5642)
        wilDoers = indirecting.setupWitness(alias="wil", hby=wilHby, tcpPort=5633, httpPort=5643)
        wesDoers = indirecting.setupWitness(alias="wes", hby=wesHby, tcpPort=5634, httpPort=5644)

        wanHab = wanHby.habByName(name="wan")
        wilHab = wilHby.habByName(name="wil")
        wesHab = wesHby.habByName(name="wes")
        seeder.seedWitEnds(palHby.db, witHabs=[wanHab, wilHab, wesHab], protocols=[kering.Schemes.tcp])

        self.palHab = palHby.makeHab(name="pal", wits=[wanHab.pre, wilHab.pre, wesHab.pre], transferable=True)

        self.witDoer = agenting.WitnessPublisher(hby=palHby)
        doers = wanDoers + wilDoers + wesDoers + [self.witDoer]
        self.toRemove = list(doers)
        doers.extend([doing.doify(self.testDo)])

        super(PublishDoer, self).__init__(doers=doers)

    def testDo(self, tymth, tock=0.0, **kwa):
        """ Run the test and exit and remove all child doers when done """
        self.wind(tymth)
        self.tock = tock
        yield self.tock

        regser = eventing.incept(pre=self.palHab.pre, baks=[], code=coring.MtrDex.Blake3_256)
        serder = eventing.issue(vcdig=regser.pre,
                                regk="EbA1o_bItVC9i6YB3hr2C3I_Gtqvz02vCmavJNoBA3Jg")
        msg = bytearray(serder.raw)
        msg.extend(core.Counter(core.Codens.SealSourceCouples, count=1,
                                gvrsn=kering.Vrsn_1_0).qb64b)
        msg.extend(Seqner(sn=self.palHab.kever.sn).qb64b)
        msg.extend(self.palHab.kever.serder.saidb)

        self.witDoer.msgs.append(dict(pre=self.palHab.pre, msg=msg))

        while not self.witDoer.cues:
            yield self.tock

        cue = self.witDoer.cues.popleft()
        assert cue["pre"] == self.palHab.pre
        assert cue["msg"] == msg

        for name in ["wes", "wil", "wan"]:
            reger = viring.Reger(name=name)
            while True:
                raw = reger.getTvt(dbing.dgKey(serder.preb, serder.saidb))
                if raw:
                    found = serdering.SerderKERI(raw=bytes(raw))
                    if found and serder.pre == found.pre:
                        break
                yield self.tock

        self.remove(self.toRemove)
        return True


def test_witness_inquisitor(mockHelpingNowUTC, seeder):
    with habbing.openHby(name="wan", salt=core.Salter(raw=b'wann-the-witness').qb64) as wanHby, \
            habbing.openHby(name="wil", salt=core.Salter(raw=b'will-the-witness').qb64) as wilHby, \
            habbing.openHby(name="wes", salt=core.Salter(raw=b'wess-the-witness').qb64) as wesHby, \
            habbing.openHby(name="pal", salt=core.Salter(raw=b'0123456789abcdef').qb64) as palHby, \
            habbing.openHby(name="qin", salt=core.Salter(raw=b'abcdef0123456789').qb64) as qinHby:
        wanDoers = indirecting.setupWitness(alias="wan", hby=wanHby, tcpPort=5632, httpPort=5642)
        wilDoers = indirecting.setupWitness(alias="wil", hby=wilHby, tcpPort=5633, httpPort=5643)
        wesDoers = indirecting.setupWitness(alias="wes", hby=wesHby, tcpPort=5634, httpPort=5644)

        wanHab = wanHby.habByName(name="wan")
        wilHab = wilHby.habByName(name="wil")
        wesHab = wesHby.habByName(name="wes")
        seeder.seedWitEnds(palHby.db, witHabs=[wanHab, wilHab, wesHab], protocols=[kering.Schemes.tcp])
        seeder.seedWitEnds(qinHby.db, witHabs=[wanHab, wilHab, wesHab], protocols=[kering.Schemes.tcp])

        palHab = palHby.makeHab(name="pal", wits=[wanHab.pre, wilHab.pre, wesHab.pre], transferable=True)
        qinHab = qinHby.makeHab(name="qin", wits=[wanHab.pre, wilHab.pre, wesHab.pre], transferable=True)

        palWitDoer = agenting.WitnessReceiptor(hby=palHby)
        palWitDoer.msgs.append(dict(pre=palHab.pre))
        qinWitDoer = agenting.WitnessReceiptor(hby=qinHby)
        qinWitDoer.msgs.append(dict(pre=qinHab.pre))

        qinWitq = agenting.WitnessInquisitor(hby=qinHby)
        # query up a few to make sure it still works
        stamp = nowIso8601()  # need same time stamp or not duplicate
        qinWitq.query(src=qinHab.pre, pre=palHab.pre, stamp=stamp, wits=palHab.kever.wits)
        qinWitq.query(src=qinHab.pre, pre=palHab.pre, stamp=stamp, wits=palHab.kever.wits)
        qinWitq.query(src=qinHab.pre, pre=palHab.pre, stamp=stamp, wits=palHab.kever.wits)
        palWitq = agenting.WitnessInquisitor(hby=palHby)
        palWitq.query(src=palHab.pre, pre=qinHab.pre, stamp=stamp, wits=qinHab.kever.wits)

        limit = 5.0
        tock = 0.03125
        doist = doing.Doist(limit=limit, tock=tock)
        doers = wanDoers + wilDoers + wesDoers + [palWitDoer, qinWitDoer]
        doist.do(doers=doers)

        for hab in [palHab, qinHab]:
            kev = hab.kever
            ser = kev.serder
            dgkey = dbing.dgKey(ser.preb, ser.saidb)

            wigs = wanHab.db.getWigs(dgkey)
            assert len(wigs) == 3
            wigs = wilHab.db.getWigs(dgkey)
            assert len(wigs) == 3
            wigs = wesHab.db.getWigs(dgkey)
            assert len(wigs) == 3

        doist = doing.Doist(limit=limit, tock=tock)
        doers = wanDoers + wilDoers + wesDoers + [qinWitq, palWitq]
        doist.do(doers=doers)

        assert palHab.pre in qinHab.kevers
        assert qinHab.pre in palHab.kevers


def test_self_addressing_witnesses_http(seeder):
    """
    Test witnessing over HTTP with self-addressing (digest) non-transferable
    ML-DSA witnesses mixed with a basic Ed25519 witness.

    wan: self-addressing ML-DSA-65 witness
    wil: self-addressing ML-DSA-44 witness
    wes: basic Ed25519 witness
    pal: controller
    """
    from falcon import testing
    import falcon
    from keri.core import eventing as keventing, parsing, MtrDex
    from keri.db import basing

    with habbing.openHby(name="wan", salt=core.Salter(raw=b'wann-the-witness').qb64) as wanHby, \
            habbing.openHby(name="wil", salt=core.Salter(raw=b'will-the-witness').qb64) as wilHby, \
            habbing.openHby(name="wes", salt=core.Salter(raw=b'wess-the-witness').qb64) as wesHby, \
            habbing.openHby(name="pal", salt=core.Salter(raw=b'0123456789abcdef').qb64) as palHby, \
            basing.openDB(name="val") as valDb, basing.openDB(name="vic") as vicDb:

        # witness habs made before setupWitness so it uses them
        wanHby.makeHab(name="wan", transferable=False, code=MtrDex.Blake3_256,
                       icode=MtrDex.ML_DSA_65_Seed)
        wilHby.makeHab(name="wil", transferable=False, code=MtrDex.Blake3_256,
                       icode=MtrDex.ML_DSA_44_Seed)
        wanDoers = indirecting.setupWitness(alias="wan", hby=wanHby, tcpPort=5632, httpPort=5642)
        wilDoers = indirecting.setupWitness(alias="wil", hby=wilHby, tcpPort=5633, httpPort=5643)
        wesDoers = indirecting.setupWitness(alias="wes", hby=wesHby, tcpPort=5634, httpPort=5644)
        wanHab = wanHby.habByName(name="wan")
        wilHab = wilHby.habByName(name="wil")
        wesHab = wesHby.habByName(name="wes")
        assert wanHab.pre.startswith('E') and wilHab.pre.startswith('E')
        assert not wanHab.kever.transferable and not wilHab.kever.transferable
        assert wesHab.pre == wesHab.kever.verfers[0].qb64
        witHabs = [wanHab, wilHab, wesHab]
        wits = [hab.pre for hab in witHabs]

        # controller learns witness KELs, as from witness OOBIs, which are
        # needed to verify signed loc scheme replies of digest witnesses
        kvy = keventing.Kevery(db=palHby.db, lax=False, local=False)
        for hab in witHabs:
            parsing.Parser().parse(ims=bytearray(hab.replay()), kvy=kvy, local=False)
        seeder.seedWitEnds(palHby.db, witHabs=witHabs, protocols=[kering.Schemes.http])
        for hab in witHabs:
            assert palHby.db.lans.get(keys=(hab.pre, kering.Schemes.http)) is not None

        palHab = palHby.makeHab(name="pal", wits=wits, toad=3)

        class WitnessingDoer(doing.DoDoer):
            def __init__(self):
                self.receiptor = agenting.Receiptor(hby=palHby)
                super().__init__(doers=[self.receiptor, doing.doify(self.testDo)])

            def testDo(self, tymth, tock=0.0, **kwa):
                self.wind(tymth)
                self.tock = tock
                _ = (yield self.tock)

                # inception receipted via synchronous /receipts API
                self.receiptor.msgs.append(dict(pre=palHab.pre))
                while not self.receiptor.cues:
                    yield self.tock
                self.receiptor.cues.popleft()
                dgkey = dbing.dgKey(palHab.pre, palHab.kever.serder.said)
                while not all(len(hab.db.getWigs(dgkey)) == 3 for hab in witHabs):
                    yield self.tock

                # interaction receipted via synchronous /receipts API
                palHab.interact()
                self.receiptor.msgs.append(dict(pre=palHab.pre, sn=1))
                while not self.receiptor.cues:
                    yield self.tock
                dgkey = dbing.dgKey(palHab.pre, palHab.kever.serder.said)
                while not all(len(hab.db.getWigs(dgkey)) == 3 for hab in witHabs):
                    yield self.tock
                self.remove([self.receiptor])
                return True

        tdoer = WitnessingDoer()
        doist = doing.Doist(limit=20.0, tock=0.03125,
                            doers=wanDoers + wilDoers + wesDoers + [tdoer])
        doist.enter()
        tymer = tyming.Tymer(tymth=doist.tymen(), duration=doist.limit)
        while not (tdoer.done or tymer.expired):
            doist.recur()
            time.sleep(doist.tock)
        doist.exit()
        assert tdoer.done is True

        # controller has full receipts for both events, one per witness index
        for sn in (0, 1):
            said = bytes(palHby.db.getKeLast(dbing.snKey(palHab.pre, sn)))
            wigs = palHby.db.getWigs(dbing.dgKey(palHab.pre, said))
            assert len(wigs) == 3
            assert sorted(core.Siger(qb64b=bytes(w)).index for w in wigs) == [0, 1, 2]

        # witnesses learned each other: digest witness KELs and loc schemes
        for hab in witHabs:
            for other in witHabs:
                if other is not hab:
                    if other in (wanHab, wilHab):  # basic wes needs no KEL
                        assert other.pre in hab.kevers
                    assert hab.db.lans.get(keys=(other.pre, kering.Schemes.http)) is not None

        # fresh validator gets fully witnessed KEL from witness /log endpoint
        app = falcon.App()
        app.add_route("/log", indirecting.KeyLogEnd(hab=wesHab))
        res = testing.TestClient(app).simulate_get("/log", params={"pre": palHab.pre})
        assert res.status_code == 200
        vkvy = keventing.Kevery(db=valDb, lax=False, local=False)
        parsing.Parser().parse(ims=bytearray(res.content), kvy=vkvy, local=False)
        vkvy.processEscrows()
        assert vkvy.kevers[palHab.pre].sn == 1
        assert wanHab.pre in vkvy.kevers and wilHab.pre in vkvy.kevers

        # fresh validator gets KEL from OOBI reply of a digest witness
        oobi = wanHab.replyToOobi(aid=palHab.pre, role=kering.Roles.witness)
        okvy = keventing.Kevery(db=vicDb, lax=False, local=False)
        parsing.Parser().parse(ims=bytearray(oobi), kvy=okvy, local=False)
        okvy.processEscrows()
        assert okvy.kevers[palHab.pre].sn == 1


def test_witness_receiptor_self_addressing(seeder):
    """
    Test WitnessReceiptor over TCP with self-addressing ML-DSA witnesses,
    including a rotation that adds a basic witness, which must be caught up
    with the KEL and the KELs of the self-addressing witnesses.
    """
    from keri.core import eventing as keventing, parsing, MtrDex

    with habbing.openHby(name="wan", salt=core.Salter(raw=b'wann-the-witness').qb64) as wanHby, \
            habbing.openHby(name="wil", salt=core.Salter(raw=b'will-the-witness').qb64) as wilHby, \
            habbing.openHby(name="wes", salt=core.Salter(raw=b'wess-the-witness').qb64) as wesHby, \
            habbing.openHby(name="pal", salt=core.Salter(raw=b'0123456789abcdef').qb64) as palHby:

        wanHby.makeHab(name="wan", transferable=False, code=MtrDex.Blake3_256,
                       icode=MtrDex.ML_DSA_65_Seed)
        wilHby.makeHab(name="wil", transferable=False, code=MtrDex.Blake3_256,
                       icode=MtrDex.ML_DSA_44_Seed)
        wanDoers = indirecting.setupWitness(alias="wan", hby=wanHby, tcpPort=5632, httpPort=5642)
        wilDoers = indirecting.setupWitness(alias="wil", hby=wilHby, tcpPort=5633, httpPort=5643)
        wesDoers = indirecting.setupWitness(alias="wes", hby=wesHby, tcpPort=5634, httpPort=5644)

        wanHab = wanHby.habByName(name="wan")
        wilHab = wilHby.habByName(name="wil")
        wesHab = wesHby.habByName(name="wes")
        kvy = keventing.Kevery(db=palHby.db, lax=False, local=False)
        for hab in (wanHab, wilHab):  # as from witness OOBIs
            parsing.Parser().parse(ims=bytearray(hab.replay()), kvy=kvy, local=False)
        seeder.seedWitEnds(palHby.db, witHabs=[wanHab, wilHab, wesHab], protocols=[kering.Schemes.tcp])

        rctDoer = ReceiptDoer(hby=palHby, wanHab=wanHab, wilHab=wilHab, wesHab=wesHab)
        doist = doing.Doist(limit=10.0, tock=0.03125,
                            doers=wanDoers + wilDoers + wesDoers + [rctDoer])
        doist.enter()
        tymer = tyming.Tymer(tymth=doist.tymen(), duration=doist.limit)
        while not (rctDoer.done or tymer.expired):
            doist.recur()
            time.sleep(doist.tock)
        doist.exit()
        assert rctDoer.done is True

        # basic wes caught up with KELs of self-addressing witnesses on rotation
        assert wanHab.pre in wesHab.kevers and wilHab.pre in wesHab.kevers
