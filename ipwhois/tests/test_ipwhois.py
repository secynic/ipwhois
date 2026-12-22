import logging
from ipwhois.tests import TestCommon
from ipwhois.ipwhois import IPWhois

LOG_FORMAT = ('[%(asctime)s] [%(levelname)s] [%(filename)s:%(lineno)s] '
              '[%(funcName)s()] %(message)s')
logging.basicConfig(level=logging.DEBUG, format=LOG_FORMAT)
log = logging.getLogger(__name__)


class TestIPWhois(TestCommon):

    def test_repr(self):

        # basic str test
        log.debug('Basic str test: {0}'.format('74.125.225.229'))
        obj = IPWhois('74.125.225.229')
        self.assertIsInstance(repr(obj), str)

        # add more specific tests


class TestASNCache(TestCommon):

    def test_asn_lookup_cached(self):

        from unittest import mock

        asn = {'asn': '15169', 'asn_registry': 'arin', 'asn_cidr': '8.8.8.0/24'}
        obj = IPWhois('8.8.8.8')

        with mock.patch.object(obj.ipasn, 'lookup', return_value=asn) as m:

            first = obj._lookup_asn()
            second = obj._lookup_asn()
            self.assertEqual(m.call_count, 1)
            self.assertEqual(first, asn)
            self.assertEqual(second, asn)

            # Mutating a returned copy must not change the cached value.
            first['asn'] = 'changed'
            self.assertEqual(obj._lookup_asn()['asn'], '15169')

            # Different arguments are looked up again.
            obj._lookup_asn(get_asn_description=False)
            self.assertEqual(m.call_count, 2)

    def test_rdap_and_whois_share_asn_lookup(self):

        from unittest import mock

        asn = {'asn': '15169', 'asn_registry': 'arin', 'asn_cidr': '8.8.8.0/24',
               'asn_country_code': 'US', 'asn_date': '', 'asn_description': ''}
        obj = IPWhois('8.8.8.8')

        with mock.patch.object(obj.ipasn, 'lookup', return_value=asn) as m:
            with mock.patch('ipwhois.rdap.RDAP.lookup', return_value={}), \
                    mock.patch('ipwhois.whois.Whois.lookup', return_value={}):
                obj.lookup_rdap()
                obj.lookup_whois()

        self.assertEqual(m.call_count, 1)